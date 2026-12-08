# Pipeline DevSecOps — IntiLink

Este documento describe la arquitectura, controles de seguridad, códigos de salida, gestión de secretos y reglas de gobierno en GitHub para el pipeline **DevSecOps** del monorepo **IntiLink** (`auth-service` y `stego-service`).

---

## 1. Flujo de Ramas y Arquitectura del Pipeline

Toda integración de código hacia entornos compartidos debe realizarse mediante **Pull Request** siguiendo estrictamente la promoción secuencial:

`feature/* -> dev -> test -> main`

```mermaid
flowchart TD
    PR["Pull Request abierto o actualizado (opened, synchronize, reopened, edited)"]
    PR --> BG["Job: branch-guard (valida feature/* -> dev, dev -> test, test -> main)"]
    PR --> SS["Job: security-scan (VulnMiner desde .trusted/ contra diff del PR)"]
    PR --> BM["Job: build-service (matriz Node 20: auth-service, stego-service)"]

    BM --> BT["Job: build-and-test (gate de compilación y etapas por rama)"]

    SS -->|"Código 0 (PASS)"| ART1["Artefacto vulnminer-report + GITHUB_STEP_SUMMARY"]
    SS -->|"Código 1 (FAIL) o 2 (ERROR)"| ART2["Artefacto vulnminer-report + bloqueo del PR"]
    ART2 --> NT["Job: notify-telegram (continue-on-error: true, checkout solo rama base)"]
    NT --> TG["API HTTPS api.telegram.org (alerta HTML sin código ni secretos)"]

    BG --> GATE{"Checks requeridos en Ruleset"}
    ART1 --> GATE
    BT --> GATE

    GATE -->|"Todos en verde + revisión CODEOWNERS"| MERGE["Merge permitido hacia rama destino"]
    GATE -->|"Cualquier check requerido falla"| BLOCK["Merge bloqueado"]
```

### Garantías de aislamiento y seguridad en GitHub Actions

1. **Evento seguro:** todos los workflows usan exclusivamente `pull_request` (nunca `pull_request_target`), evitando ejecutar código no confiable con permisos de escritura o acceso a secretos.
2. **Mínimo privilegio:** `permissions: contents: read` declarado a nivel de workflow en los tres archivos.
3. **Inmutabilidad del detector durante el análisis (`.trusted/`):** el job `security-scan` descarga el código del PR en la raíz de trabajo y realiza un segundo checkout de la rama destino (`github.base_ref`) en `.trusted/`. El CLI `VulnMiner` se invoca desde `.trusted/tools/vulnminer/`, impidiendo que un PR modifique el modelo o las reglas que lo auditan.
4. **Aislamiento de secretos en notificaciones:** el job `notify-telegram` hace checkout **únicamente de la rama base**, nunca del código del PR, descarga solo el archivo de datos `analisis.json` del artefacto `vulnminer-report` y pasa `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` exclusivamente en el `env:` del paso de envío.
5. **Prevención de inyección en shell:** ningún valor controlable por el autor del PR (`github.head_ref`, `github.base_ref`, etc.) se interpola directamente en bloques `run:`; todos se inyectan mediante variables de entorno (`env:`).

---

## 2. Tabla de Checks del Pipeline

Los nombres de los jobs (`name:`) coinciden de forma exacta con los identificadores que deben registrarse como **Required Status Checks** en los Rulesets de GitHub:

| Nombre del check (`name:`) | Workflow | ¿Requerido para merge? | Ramas destino (`base_ref`) | Qué valida |
| --- | --- | :---: | --- | --- |
| `branch-guard` | `.github/workflows/branch-guard.yml` | **Sí** | `dev`, `test`, `main` | Impone el flujo `feature/* -> dev -> test -> main`. Rechaza cualquier otra combinación de ramas. |
| `security-scan` | `.github/workflows/security-scan.yml` | **Sí** | `dev`, `test`, `main` | Ejecuta `VulnMiner` desde `.trusted/` con `--diff-base origin/<base>`, `--fail-on Alta` y `--min-confidence 0.60`, sube `vulnminer-report` (30 días) y escribe el resumen sin fragmentos de código. |
| `build-and-test` | `.github/workflows/build-and-test.yml` | **Sí** | `dev`, `test`, `main` | Consolida la matriz `build-service` (`npm ci`, `npm run build`, `npm test`), levanta el stack efímero Docker Compose, ejecuta pruebas de integración (`dev`, `test`, `main`), pruebas funcionales/API/RBAC/Zero-Trust/IDOR/DLP (`test`, `main`) y validación final de liberación (`main`). |
| `build-service (auth-service)` | `.github/workflows/build-and-test.yml` | Cubierto por `build-and-test` | `dev`, `test`, `main` | Instalación limpia, compilación TypeScript (`tsc`) y pruebas unitarias (`auth.unit.test.js`) en `auth-service`. |
| `build-service (stego-service)` | `.github/workflows/build-and-test.yml` | Cubierto por `build-and-test` | `dev`, `test`, `main` | Instalación limpia, compilación TypeScript (`tsc`) y pruebas unitarias (`stego.unit.test.js`) en `stego-service`. |
| `notify-telegram` | `.github/workflows/security-scan.yml` | **No** (`continue-on-error: true`) | `dev`, `test`, `main` (solo si `security-scan` falla) | Envía alerta HTML escapada a Telegram ante rechazo por vulnerabilidades o error del analizador, sin bloquear ni desbloquear el merge. |

### Matriz de controles automatizados por rama destino (Tabla 2)

El workflow `build-and-test.yml` junto con `branch-guard.yml` y `security-scan.yml` ejecutan de forma obligatoria los siguientes controles según la rama destino del Pull Request:

| Control obligatorio | `dev` | `test` | `main` | Implementación activa |
| :--- | :---: | :---: | :---: | :--- |
| Validación de flujo de ramas | ✓ | ✓ | ✓ | `.github/workflows/branch-guard.yml` (`feature/* -> dev -> test -> main`) |
| Compilación TypeScript (`tsc`) | ✓ | ✓ | ✓ | `npm ci && npm run build` en `auth-service` y `stego-service` |
| Modelo SEMMA (`VulnMiner`) | ✓ | ✓ | ✓ | `.github/workflows/security-scan.yml` desde `.trusted/` (`--diff-base`) |
| Pruebas unitarias | ✓ | ✓ | ✓ | `npm test` (`auth-service/tests/auth.unit.test.js`, `stego-service/tests/stego.unit.test.js`) |
| Pruebas de integración | ✓ | ✓ | ✓ | `scripts/ci_stack.sh up` + `node --test scripts/test_integration.mjs` |
| Pruebas funcionales (LSB / Magic Bytes) | — | ✓ | ✓ | `node --test scripts/test_qa_api_auth.mjs` (`T09`, `T10`) |
| Pruebas de contrato y endpoints API | — | ✓ | ✓ | `node --test scripts/test_qa_api_auth.mjs` (`IntiLink.postman_collection.json`, `T05`, `T06`) |
| Pruebas de autenticación, RBAC, Zero-Trust, IDOR y DLP | — | ✓ | ✓ | `CI_TEST_DOCKER_CONTROLS=true node --test scripts/test_qa_api_auth.mjs` (`T02`–`T04`, `T07`, `T08`, `T11`, `T12`) |
| Validación final y manifiesto de versión estable | — | — | ✓ | Paso final en `build-and-test.yml` (`head_ref == test`, higiene de índice Git, integridad de archivos críticos y `$GITHUB_STEP_SUMMARY`) |
| Generación de reportes y notificación Telegram | ✓ | ✓ | ✓ | Artefacto `vulnminer-report` (`analisis.json` + `analisis.html`) + `scripts/notify_telegram.py` |

### Registro de versión estable tras fusión en `main`

Una vez aprobado y fusionado un Pull Request `test -> main`, se registra la versión estable liberada mediante etiqueta anotada firmada o verificada sobre `main`:

```bash
git checkout main && git pull origin main
git tag -a v1.0.0 -m "Release estable v1.0.0 validada por pipeline DevSecOps"
git push origin v1.0.0
```

### Ejecución en CI y en un clon limpio

En un clon limpio o en un runner efímero de GitHub Actions **no existen archivos `.env` ni claves criptográficas versionadas** (`**/keys/*.pem` y `**/keys/*.key` están excluidos del repositorio):

1. **Creación de `.env` desde las plantillas:** `docker-compose.yml` exige la presencia de `auth-service/.env` y `stego-service/.env` mediante `env_file`, por lo que antes de invocar `docker compose config` o `docker compose up` deben copiarse desde `.env.example`.
2. **Generación de `SERVICE_TOKEN` efímero en CI:** sustituir el marcador de ejemplo por un secreto aleatorio generado al vuelo con `openssl rand -hex 32`, aplicando **exactamente el mismo valor en ambos servicios** sin imprimirlo en consola:
   ```bash
   cp auth-service/.env.example auth-service/.env
   cp stego-service/.env.example stego-service/.env
   TOKEN_CI="$(openssl rand -hex 32)"
   sed -i "s|^SERVICE_TOKEN=.*|SERVICE_TOKEN=${TOKEN_CI}|" auth-service/.env stego-service/.env
   unset TOKEN_CI
   ```
3. **Generación automática de claves JWT y TLS en contenedor:** ni `private.pem`, ni `public.pem`, ni `tls.key`/`tls.crt` se versionan en Git. Al arrancar `auth-service`, `docker-entrypoint.sh` genera el par RSA 2048 (`RS256`) y el certificado autofirmado dentro del volumen privado `jwt_keys` (`/run/keys`), que `stego-service` monta en modo solo lectura (`:ro`) una vez que `auth-db` y `auth-service` reportan estado `healthy`.

---

## 3. Tabla de Códigos de Salida

### 3.1 Scanner `VulnMiner` (`tools/vulnminer/vulnminer.py`)

| Código | Estado (`overall_result`) | Significado | Efecto en `security-scan` y en el PR |
| :---: | :---: | --- | --- |
| `0` | `PASS` | Análisis completado sin hallazgos con severidad `>= Alta` y confianza `>= 0.60` (o diff sin archivos analizables). | Job en verde; permite continuar con el merge si los demás checks pasan. |
| `1` | `FAIL` | Se detectó al menos un hallazgo bloqueante (`Alta` o `Crítica` con confianza `>= 0.60`). | Job falla, bloquea el PR y dispara `notify-telegram` con estado *Integración rechazada*. |
| `2` | `ERROR` | Error de ejecución (ausencia de `.trusted/tools/vulnminer` en rama base, referencia git inválida, parámetros inválidos o excepción interna). | Job falla (fail-closed), bloquea el PR y dispara `notify-telegram` con estado *Error de ejecución del análisis*. |

### 3.2 Script `scripts/notify_telegram.py`

| Código | Condición | Motivo de diseño |
| :---: | --- | --- |
| `0` | Envío exitoso, modo `--dry-run`, credenciales ausentes, JSON faltante/corrupto o fallo de red/API de Telegram tras reintento. | El bloqueo del PR depende exclusivamente de `security-scan`, nunca de la disponibilidad externa de Telegram. |

---

## 4. Secretos y Variables de Configuración en GitHub

### Secretos de repositorio (`Settings -> Secrets and variables -> Actions -> Secrets`)

| Nombre del secreto | Requerido por | Descripción y reglas de seguridad |
| --- | --- | --- |
| `TELEGRAM_BOT_TOKEN` | Job `notify-telegram` (`security-scan.yml`) | Token del bot emitido por `@BotFather`. Nunca debe escribirse en archivos, `echo`, URLs registradas en logs ni trazas de error. |
| `TELEGRAM_CHAT_ID` | Job `notify-telegram` (`security-scan.yml`) | Identificador numérico del canal o grupo de alertas de seguridad del equipo. |

> [!IMPORTANT]
> En repositorios públicos o con colaboradores externos, GitHub no expone `secrets.*` en Pull Requests provenientes de *forks*; en ese escenario `notify-telegram` detecta las variables vacías, registra un aviso sin fallar y finaliza con código `0`.

Consulta la guía operativa completa de configuración manual en la interfaz de GitHub y ejecución de los escenarios `E01`–`E12` en [`docs/guia_github_ui_y_escenarios_E01_E12.md`](guia_github_ui_y_escenarios_E01_E12.md).

---

## 5. Rulesets a Configurar Manualmente en GitHub

Configurar en `Settings -> Rules -> Rulesets -> New branch ruleset` después de que las ramas `dev`, `test` y `main` existan en el remoto y contengan los workflows iniciales.

> [!NOTE]
> **Despliegue inicial (primer PR de bootstrap):** dado que `security-scan` ejecuta `VulnMiner` desde `.trusted/` (rama base), en el primer PR hacia una rama que aún no contiene `tools/vulnminer/` el job devolverá código `2` de forma intencional. Una vez incorporada esta base en `dev`, `test` y `main`, activar los Rulesets descritos a continuación.

### 5.1 Ruleset común o por rama para `dev`, `test` y `main`

Crear tres Rulesets activos (`Enforcement status: Active`), uno por cada rama protegida (`dev`, `test`, `main`), o un Ruleset base complementado con reglas más estrictas en `main`:

#### A. Ruleset `protect-dev` (Target branch: `dev`)
- **Restrict deletions:** activado (impide borrar la rama `dev`).
- **Block force pushes:** activado (impide reescribir historial).
- **Require a pull request before merging:** activado.
  - *Required approvals:* `1` (mínimo recomendado).
  - *Dismiss stale pull request approvals when new commits are pushed:* activado.
  - *Require review from Code Owners:* **activado** (protege `.github/workflows/`, `tools/vulnminer/`, `scripts/` y `.github/CODEOWNERS` mediante `@Jdquimbiulco @StevenDev77 @Pa004`).
- **Require status checks to pass:** activado.
  - *Require branches to be up to date before merging:* activado.
  - *Status checks that are required:*
    1. `branch-guard`
    2. `security-scan`
    3. `build-and-test`
  - *(No marcar `notify-telegram` como check requerido).*

#### B. Ruleset `protect-test` (Target branch: `test`)
- **Restrict creations / deletions:** restringir eliminación activado.
- **Block force pushes:** activado.
- **Require a pull request before merging:** activado.
  - *Required approvals:* `1`.
  - *Dismiss stale pull request approvals when new commits are pushed:* activado.
  - *Require review from Code Owners:* **activado**.
  - *Require conversation resolution before merging:* activado.
- **Require status checks to pass:** activado (`Require branches to be up to date before merging` activado).
  - *Status checks that are required:*
    1. `branch-guard`
    2. `security-scan`
    3. `build-and-test`

#### C. Ruleset `protect-main` (Target branch: `main`)
- **Restrict deletions:** activado.
- **Block force pushes:** activado.
- **Require linear history** *(opcional recomendado)*: activado o merge commit controlado según criterio del equipo.
- **Require a pull request before merging:** activado.
  - *Required approvals:* `2` (recomendado para producción; mínimo `1` si el equipo opera con revisiones cruzadas reducidas).
  - *Dismiss stale pull request approvals when new commits are pushed:* activado.
  - *Require review from Code Owners:* **activado**.
  - *Require conversation resolution before merging:* activado.
- **Require status checks to pass:** activado (`Require branches to be up to date before merging` activado).
  - *Status checks that are required:*
    1. `branch-guard`
    2. `security-scan`
    3. `build-and-test`
- **Bypass list:** vacía (ni siquiera administradores deberían saltarse los checks sin dejar rastro de auditoría).
