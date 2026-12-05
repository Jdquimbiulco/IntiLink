# Informe de Implementación y Verificación — Pipeline DevSecOps (IntiLink)

**Repositorio:** `IntiLink` (`auth-service` + `stego-service`)  
**Rama de trabajo:** `chore/devsecops-pipeline` (creada desde `main` @ `2e7b539`, sin push a `main`)  
**Motor SAST/ML integrado:** `VulnMiner v1.0.0` (origen `2fa67255fd2c97062698e8ffbe9d39aedf713f0d`)  
**Flujo obligatorio de promoción:** `feature/* -> dev -> test -> main`

---

## 1. Resumen Ejecutivo de Estado

| Componente / Requisito | Estado | Evidencia / Ubicación |
| --- | :---: | --- |
| 1. Higiene del repositorio (`.env`, `dist/`, `node_modules/`, `private.pem`) | ✅ Completado | Commit `a76ac09` · `.gitignore` actualizado · 4,588 archivos generados/sensibles retirados del índice |
| 2. Incorporación y fijación de versión de `VulnMiner` | ✅ Completado | Commit `f978132` · `tools/vulnminer/` + `tools/vulnminer/VERSION` |
| 3. Workflows de GitHub Actions (`branch-guard`, `security-scan`, `build-and-test`) | ✅ Completado | Commit `20f3104` · `.github/workflows/*.yml` |
| 4. Notificador `scripts/notify_telegram.py` (solo biblioteca estándar) | ✅ Completado | Commit `eee709d` · `scripts/notify_telegram.py` |
| 5. Protección de rutas críticas con `CODEOWNERS` | ✅ Completado | Commit `7cb8bf9` · `.github/CODEOWNERS` (`@Jdquimbiulco @StevenDev77 @Pa004`) |
| 6. Documentación técnica DevSecOps y etapas omitidas en `README.md` | ✅ Completado | Commit `9bcce6c` · `docs/devsecops.md` y `README.md` |
| 7. Verificación local (`scan`, `--diff-base` con SQLi código `1`, `--dry-run`, validación YAML/bash) | ✅ Completado | Rama de prueba creada, validada y eliminada (`feature/test-sqli-temp`) |

---

## 2. Detalle de Cambios Realizados por Tarea

### Tarea 1 — Higiene del Repositorio y Diagnóstico de Secretos
1. **Retiro del índice de Git (`git rm --cached`):**
   - Se eliminaron del control de versiones `auth-service/.env` y `stego-service/.env`, manteniendo intactas las plantillas `auth-service/.env.example` y `stego-service/.env.example`.
   - Al auditar `git ls-files`, se detectó que **`auth-service/dist/`, `stego-service/dist/`, `auth-service/node_modules/` y `stego-service/node_modules/` estaban versionados** pese a figurar en `.gitignore` (4,586 archivos compilados y de dependencias). Todos fueron retirados del índice con `git rm -r --cached`.
   - Se confirmó que **`**/keys/private.pem` nunca estuvo versionado** (solo existen `auth-service/keys/public.pem` y `stego-service/keys/public.pem`).
2. **Refuerzo de `.gitignore`:**
   - Se sustituyó `auth-service/keys/private.pem` por el patrón global `**/keys/private.pem` más `**/keys/*.key`.
   - Se agregaron `reportes/`, `.trusted/`, `__pycache__/`, `*.py[cod]`, `.venv/` y `.pytest_cache/`.
   - Se añadieron las excepciones `!tools/vulnminer/data/` y `!tools/vulnminer/data/**` para que la regla previa `**/data/` (pensada para `stego-service/data/`) no bloqueara el catálogo OWASP ni los datos de referencia de `VulnMiner`.
3. **Evaluación de secretos en los `.env` retirados (sin exponer valores):**
   - Todas las claves coinciden exactamente con `.env.example` (incluyendo la cadena local de PostgreSQL para Docker), **con excepción de `SERVICE_TOKEN`** en ambos servicios.
   - El valor encontrado en `SERVICE_TOKEN` es una frase en minúsculas con guiones bajos (`snake_case`, 29 caracteres, entropía Shannon `3.80`) con vocabulario de entorno de prueba/desarrollo. Aunque no corresponde a una llave aleatoria de alta entropía, **al haber quedado grabado en el historial previo de Git debe rotarse obligatoriamente si se usó fuera del entorno local** y nunca reutilizarse en `dev`, `test` o `main`.

---

### Tarea 2 — Incorporación de `VulnMiner`
1. **Verificación previa del repositorio de origen:**
   - `git status --porcelain` en `Laboratorio1_Modelo_Mineria_Datos`: **vacío** (árbol limpio, sin cambios pendientes).
   - Último commit verificado (`git log -1 --oneline`): `2fa6725 updated changes` (hash completo: `2fa67255fd2c97062698e8ffbe9d39aedf713f0d`).
2. **Estructura incorporada en `tools/vulnminer/`:**
   - Se copiaron `src/`, `models/`, `data/`, `tests/`, `pyproject.toml`, `requirements.txt`, `requirements-dev.txt`, `README.md` y `vulnminer.py`.
   - Se excluyeron `.git/`, `test_microservices/`, `notebooks/`, `__pycache__/`, `reportes/`, `.venv/`, `.pytest_cache/`, además de carpetas académicas pesadas no requeridas en ejecución (`entregables/` y figuras de entrenamiento).
   - Se creó `tools/vulnminer/VERSION` con `2fa67255fd2c97062698e8ffbe9d39aedf713f0d`.
3. **Ajuste clave de autodescubrimiento (`tools/vulnminer/src/scanner/discovery.py`):**
   - Al alojar `tools/vulnminer/` dentro del propio monorepo `IntiLink`, una corrida inicial demostró que `VulnMiner` detectaba `tools/vulnminer` como un tercer microservicio Python y analizaba sus propios tests y patrones regex, provocando falsos positivos.
   - Se añadieron `"tools"`, `".trusted"` y `".github"` a `IGNORED_DIRS` en `discovery.py`, garantizando que el analizador evalúe únicamente los servicios reales del proyecto (`auth-service`, `stego-service` y archivos de infraestructura en raíz).

---

### Tarea 3 — Workflows de GitHub Actions (`.github/workflows/`)

Todos los workflows cumplen las políticas transversales de seguridad:
- Disparador exclusivo `pull_request` (`types: [opened, synchronize, reopened, edited]`, `branches: [dev, test, main]`), **nunca** `pull_request_target`.
- Permisos mínimos a nivel de workflow: `permissions: contents: read`.
- Control de concurrencia por PR (`cancel-in-progress: true`).
- `timeout-minutes` explícito en todos los jobs.
- Acciones fijadas a versión mayor estable (`actions/checkout@v4`, `actions/setup-python@v5`, `actions/setup-node@v4`, `actions/upload-artifact@v4`, `actions/download-artifact@v4`).
- Cero interpolación directa de `${{ github.head_ref }}` o `${{ github.base_ref }}` en scripts bash (todo pasa por `env:`).

#### 3.1 `.github/workflows/branch-guard.yml`
- **Job / Check:** `branch-guard` (`timeout-minutes: 5`).
- Permite únicamente `feature/* -> dev` (exigiendo sufijo no vacío tras `feature/`), `dev -> test` y `test -> main`. Cualquier otra combinación imprime mensaje explícito en `stderr` y termina con `exit 1`.

#### 3.2 `.github/workflows/security-scan.yml`
- **Job requerido:** `security-scan` (`timeout-minutes: 15`):
  1. Checkout del PR en `.` con `fetch-depth: 0`.
  2. Checkout confiable de `${{ github.base_ref }}` en `.trusted/`.
  3. Verificación de existencia de `.trusted/tools/vulnminer/vulnminer.py`; si aún no existe en la rama destino (primer PR de bootstrap), genera `reportes/analisis.json` con estado `ERROR` y termina con **código `2`** y mensaje explícito.
  4. `setup-python@v5` (`3.11`) con caché `pip` apuntando a `.trusted/tools/vulnminer/requirements.txt` e instalación de dependencias.
  5. Ejecución de `.trusted/tools/vulnminer/vulnminer.py scan .` con `--diff-base "origin/${BASE}"`, `--commit`, `--branch-source`, `--branch-target`, `--pr-number`, `--fail-on Alta`, `--min-confidence 0.60`, `--format json,html` y `--output ./reportes` (propaga códigos `1` y `2` haciendo fallar el job).
  6. Publicación siempre activa (`if: always()`) del artefacto `vulnminer-report` (`retention-days: 30`) y resumen Markdown en `$GITHUB_STEP_SUMMARY` sin fragmentos de código.
- **Job informativo de alerta:** `notify-telegram` (`timeout-minutes: 5`):
  - `needs: security-scan`, `if: always() && needs.security-scan.result == 'failure'`, `continue-on-error: true` (jamás bloquea ni desbloquea un merge).
  - Checkout **exclusivo** de `${{ github.base_ref }}` (sin código del PR), descarga `vulnminer-report` y ejecuta `scripts/notify_telegram.py` pasando `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` únicamente en el `env:` de ese paso.

#### 3.3 `.github/workflows/build-and-test.yml`
- **Job de matriz:** `build-service` (`auth-service`, `stego-service`) sobre Node.js 20 con caché npm: ejecuta `npm ci`, `npm run build` y `npm test --if-present`.
- **Job agregador / check requerido:** `build-and-test` (`name: build-and-test`, `needs: build-service`, `if: always()`):
  - Evita colisiones de nombres de check en GitHub Rulesets consolidando el estado de ambos microservicios bajo el nombre exacto `build-and-test`.
  - Ejecuta activamente la validación `head_ref == test` cuando `base_ref == 'main'`.
  - Mantiene las etapas aún inexistentes como pasos **omitidos (`Skipped`)** condicionados por variables de repositorio (`ENABLE_INTEGRATION_TESTS` en `dev`, `ENABLE_QA_TESTS` en `test`, `ENABLE_RELEASE_ARTIFACT_CHECK` en `main`) con comentarios `TODO` claros y sin simulaciones que pasen en falso.

---

### Tarea 4 — Script `scripts/notify_telegram.py`
- Implementado 100 % con la biblioteca estándar de Python (`argparse`, `collections`, `html`, `json`, `os`, `pathlib`, `sys`, `time`, `urllib.error`, `urllib.request`).
- Escapa todo dato externo con `html.escape(..., quote=True)` después de truncar cadenas crudas (evitando cortar entidades HTML a la mitad).
- Incluye estado (*Integración rechazada* o *Error de ejecución del análisis*), repositorio, desarrollador, PR, commit corto (7 caracteres), integración `origen -> destino`, microservicios afectados, conteo de vulnerabilidades bloqueantes/totales, resumen agrupado por severidad + categoría OWASP y enlace al run.
- Garantiza longitud máxima `<= 4096` caracteres recortando únicamente la lista de categorías y preservando encabezado y enlace.
- Petición HTTPS `POST` a `api.telegram.org` con `timeout=10` s y `1` reintento; cualquier excepción HTTP o de red se registra en `stderr` **redactando el token, el chat ID y la URL**, finalizando siempre con código `0`.
- Soporta `--dry-run` para inspección local sin secretos.

---

### Tareas 5 y 6 — `CODEOWNERS` y Documentación
- **`.github/CODEOWNERS`:** exige revisión de `@Jdquimbiulco @StevenDev77 @Pa004` para cambios en `/.github/CODEOWNERS`, `/.github/workflows/`, `/tools/vulnminer/` y `/scripts/`.
- **`docs/devsecops.md` y `README.md`:** documentan arquitectura Mermaid del pipeline, tabla de checks requeridos y no requeridos, códigos de salida, secretos/variables y guía paso a paso para configurar los Rulesets en GitHub, además del detalle de pruebas pendientes omitidas en CI.

---

## 3. Resultados de las Pruebas y Verificaciones Ejecutadas

### 3.1 Escaneo base sobre el repositorio completo (`PASS` — código `0`)
Comando ejecutado:
```bash
python tools/vulnminer/vulnminer.py scan . --format json --output /tmp/r
```
Resultado obtenido:
- **Código de salida:** `0` (`overall_result: "PASS"`)
- **Microservicios detectados:** `2` (`auth-service`, `stego-service`)
- **Archivos analizados:** `26` (excluyendo `node_modules/`, `dist/`, `.env*`, `keys/`, `tools/`, `.github/`)
- **Hallazgos totales:** `2` advertencias de diseño `Media` en `authController.ts` (líneas 51 y 75, `A06:2025 Insecure Design`, confianza `0.66` y `0.62`, `blocking: false`)
- **Hallazgos bloqueantes (`>= Alta`):** `0`

---

### 3.2 Prueba incremental `--diff-base` con vulnerabilidad SQLi plantada (`FAIL` — código `1`)
1. Se creó una rama local temporal `feature/test-sqli-temp` e inyectó una consulta SQL por interpolación de plantilla en `auth-service/src/controllers/authController.ts`.
2. Se ejecutó:
   ```bash
   python tools/vulnminer/vulnminer.py scan . \
     --diff-base chore/devsecops-pipeline \
     --commit 8064e3e3919567a71c216c56d35313994ac593e1 \
     --branch-source feature/test-sqli-temp \
     --branch-target dev \
     --pr-number 15 \
     --fail-on Alta \
     --min-confidence 0.60 \
     --format json,html \
     --output /tmp/r-sqli
   ```
3. Resultado obtenido:
   - **Código de salida:** `1` (`overall_result: "FAIL"`)
   - **Archivos analizados en el diff:** `1` (`auth-service/src/controllers/authController.ts`)
   - **Hallazgos bloqueantes:** `3` (`A05:2025 Injection`, severidad `Alta`, confianza `0.64–0.66`, `blocking: true`, sin filtrar fragmentos de código en `stdout`, JSON ni HTML)
4. Al finalizar la prueba se regresó a `chore/devsecops-pipeline`, se eliminó la rama temporal (`git branch -D feature/test-sqli-temp`) y se limpiaron los archivos temporales en `/tmp`.

---

### 3.3 Mensaje real generado por `scripts/notify_telegram.py --dry-run`
Ejecutado contra el `analisis.json` real producido en la prueba de SQLi anterior:

```html
🚨 <b>Alerta DevSecOps — Integración rechazada</b>

<b>Estado:</b> Integración rechazada
<b>Repositorio:</b> <code>Jdquimbiulco/IntiLink</code>
<b>Desarrollador:</b> <code>Jdquimbiulco</code>
<b>Pull Request:</b> #15
<b>Commit:</b> <code>8064e3e</code>
<b>Integración:</b> <code>feature/test-sqli-temp -&gt; dev</code>
<b>Microservicios afectados:</b> auth-service
<b>Vulnerabilidades:</b> 3 bloqueantes (4 totales)

<b>Categorías y severidades detectadas:</b>
• <b>[Alta]</b> A05:2025 Injection (x3) [BLOQUEANTE]
• <b>[Media]</b> A06:2025 Insecure Design

🔗 <a href="https://github.com/Jdquimbiulco/IntiLink/actions/runs/123456789">Ver ejecución en GitHub Actions</a>
```

**Pruebas adicionales superadas por `notify_telegram.py`:**
- Reporte inexistente -> genera estado `Error de ejecución del análisis` y retorna `0`.
- Reporte con JSON corrupto -> genera estado `Error de ejecución del análisis` y retorna `0`.
- Inyección HTML en autor/ramas (`dev<script>`, `feature/test&fix`) -> escapada correctamente (`dev&lt;script&gt;`, `feature/test&amp;fix`).
- Reporte masivo con 120 categorías distintas -> recortado automáticamente a `4,073` caracteres (`<= 4,096`) conservando intactos el encabezado y el enlace al run.
- Fallo de red simulado con token canario -> realiza 2 intentos (inicial + 1 reintento), retorna código `0` y no expone ni el token ni el chat ID en `stdout`/`stderr`.

---

### 3.4 Validación de Workflows (`actionlint`, YAML y Shell)
- **`actionlint`:** se verificó en el sistema (`command -v actionlint` y búsqueda en rutas de usuario/sistema) y el binario no está instalado localmente.
- **Validaciones ejecutadas en su lugar:**
  - Parseo estructural completo de `branch-guard.yml`, `security-scan.yml` y `build-and-test.yml` con `PyYAML`.
  - Validación sintáctica `bash -n` sobre los **14 bloques `run:`** extraídos de los tres workflows (`0` errores).
  - Prueba funcional de `branch-guard` sobre **8 combinaciones de ramas**:
    - Permitidas (`rc=0`): `feature/login -> dev`, `dev -> test`, `test -> main`.
    - Rechazadas (`rc=1`): `feature/ -> dev`, `feature/login -> test`, `feature/login -> main`, `dev -> main`, `chore/devsecops-pipeline -> dev`.
  - Ejecución real del bloque generador de `$GITHUB_STEP_SUMMARY` verificando la tabla Markdown resultante.

---

## 4. Historial de Commits en `chore/devsecops-pipeline`

| Commit | Mensaje |
| :---: | --- |
| `a76ac09` | `chore: retirar .env, dist y node_modules del índice y reforzar .gitignore` |
| `f978132` | `feat(security): incorporar scanner VulnMiner en tools/vulnminer` |
| `20f3104` | `ci(workflows): agregar branch-guard, security-scan y build-and-test para PRs` |
| `eee709d` | `feat(ci): implementar script notify_telegram.py con biblioteca estándar` |
| `7cb8bf9` | `chore(github): definir CODEOWNERS para workflows, vulnminer y scripts` |
| `9bcce6c` | `docs(devsecops): documentar pipeline, checks, códigos, secretos y rulesets` |

---

## 5. Checklist de Puesta en Marcha y Verificaciones Pendientes en GitHub Real

Para dejar el flujo operando de extremo a extremo en GitHub, realiza los siguientes pasos en orden:

1. **Rotar secretos previos:** cambiar cualquier `SERVICE_TOKEN` que se haya reutilizado a partir de los `.env` antiguamente versionados.
2. **Normalizar ramas remotas (`dev`, `test`, `main`):**
   - Actualmente en el remoto figura `origin/Dev` (con `D` mayúscula). Git y GitHub distinguen mayúsculas/minúsculas en nombres de ramas: debes crear y usar **`dev`** y **`test`** en minúsculas exactas.
3. **Bootstrap inicial del pipeline:**
   - Integrar primero esta base (`tools/vulnminer/`, `.github/workflows/`, `scripts/`, `.github/CODEOWNERS`) en `main`, `test` y `dev` **antes** de activar `security-scan` como check obligatorio bloqueante, ya que en el primer PR contra una rama que aún no posee `.trusted/tools/vulnminer/` el job devolverá código `2` de forma intencional.
4. **Configurar secretos en GitHub (`Settings -> Secrets and variables -> Actions`):**
   - `TELEGRAM_BOT_TOKEN`
   - `TELEGRAM_CHAT_ID`
5. **Activar Rulesets en GitHub (`Settings -> Rules -> Rulesets`)** para `dev`, `test` y `main` (según `docs/devsecops.md`):
   - Bloquear borrado y `force push`.
   - Exigir Pull Request con aprobación y `Require review from Code Owners` activo.
   - Exigir como checks obligatorios exactamente: `branch-guard`, `security-scan` y `build-and-test` (dejando fuera `notify-telegram`).
6. **Pruebas empíricas en GitHub (lo que no puede comprobarse sin el servidor remoto):**
   - Correr `actionlint` en CI o localmente si se instala el binario.
   - Abrir un PR inválido (ej. `feature/prueba -> main`) y verificar que `branch-guard` bloquee el botón de *Merge*.
   - Abrir un PR válido `feature/prueba -> dev` con código limpio y verificar `branch-guard`, `security-scan` (resumen en *Checks* + artefacto `vulnminer-report`) y `build-and-test` en verde.
   - Empujar un commit con vulnerabilidad de prueba en ese PR para confirmar bloqueo por `security-scan` (código `1`), descarga del artefacto en `notify-telegram` y recepción real de la alerta en el grupo/chat de Telegram.
