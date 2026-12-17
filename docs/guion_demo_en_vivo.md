# Guía Progresiva y Guion de Demostración en Vivo — Pipeline DevSecOps IntiLink

Esta guía está organizada de forma **progresiva** (de lo general a lo práctico): primero explica cómo funciona el flujo, qué hace cada **Ruleset** y cada **Workflow**, luego te da la **receta rápida para subir cualquier cambio nuevo** (copiar y pegar), y al final incluye el **guion completo para la demostración en vivo** frente al docente.

---

## Parte 1. ¿Cómo funciona el flujo completo? (Visión general)

En **IntiLink**, ningún cambio puede llegar directo a producción (`main`). Todo código nuevo sigue obligatoriamente una escalera de 4 niveles:

`feature/*` → `dev` → `test` → `main`

```mermaid
flowchart TD
    DEV["Desarrollador hace cambios"] --> PUSH{"¿Intenta git push directo a dev/test/main?"}
    PUSH -->|"Sí"| REJ["🚫 Rulesets (protect-dev / test / main) rechazan con GH013 (E11)"]
    PUSH -->|"No: crea rama feature/* y abre Pull Request"| CI["GitHub Actions dispara los 3 workflows en paralelo"]

    CI --> BG["1. branch-guard: ¿La ruta de ramas está permitida?"]
    CI --> SS["2. security-scan: VulnMiner desde .trusted/ sobre git diff"]
    CI --> BT["3. build-and-test: compilación + pruebas según la rama"]

    SS -->|"Código 1 (vuln) o 2 (error)"| TG["notify-telegram (no requerido): alerta al grupo de Telegram"]

    BG --> GATE{"Candado de GitHub: Rulesets protect-dev / protect-test / protect-main"}
    SS --> GATE
    BT --> GATE

    GATE -->|"Los 3 checks en ✅ verde"| OK["✅ Botón Merge habilitado -> promueve rama"]
    GATE -->|"Cualquiera en ❌ rojo"| NO["🔒 Botón Merge BLOQUEADO en gris"]
```

> **Idea clave para explicar al docente:**
> Los **Workflows de GitHub Actions** (`branch-guard`, `security-scan`, `build-and-test`) son los **inspectores** que evalúan el Pull Request y dan un veredicto (✅ o ❌). Los **Rulesets** (`protect-dev`, `protect-test`, `protect-main`) son los **candados del servidor GitHub** que hacen cumplir ese veredicto bloqueando el `push` directo y el botón de `Merge`.

---

## Parte 2. ¿En qué consiste cada Ruleset? (Los 3 candados de GitHub)

Los **Rulesets** viven en `Settings -> Rules -> Rulesets` dentro de GitHub. Todos están en estado **Active** y con **Bypass list vacía** (ni siquiera el dueño del repositorio puede saltárselos).

| Ruleset                    | Rama que protege | Reglas activas                                                                                                                                        | Qué impide en la práctica                                                                                                                                       |
| :------------------------- | :--------------: | :---------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`protect-dev`**  |     `dev`     | Sin `push` directo · sin `force push` · sin borrado · exige PR · exige los 3 checks (`branch-guard`, `security-scan`, `build-and-test`) | Impide subir código sin revisar al entorno de integración (`GH013`) y bloquea cualquier PR vulnerable o con pruebas rotas.                                    |
| **`protect-test`** |     `test`     | Mismas reglas estrictas sobre `test`                                                                                                                | Impide que una rama `feature/*` salte directo a QA y bloquea el paso a `test` si fallan las pruebas funcionales, API, RBAC o Zero Trust.                      |
| **`protect-main`** |     `main`     | Mismas reglas estrictas sobre producción (`main`)                                                                                                  | Garantiza que a producción **solo** llegue código proveniente de `test` que ya superó todos los controles de seguridad, pruebas y verificación final. |

*(Complemento en el repo: `.github/CODEOWNERS` exige revisión del equipo `@Jdquimbiulco @StevenDev77 @Pa004` si alguien intenta tocar los workflows, `tools/vulnminer/` o `scripts/`).*

---

## Parte 3. ¿En qué consiste cada Workflow? (Los 3 inspectores automáticos)

Todos los workflows viven en `.github/workflows/`, se disparan únicamente con el evento seguro `pull_request` (nunca `pull_request_target`), usan permiso mínimo `contents: read` y pasan variables por `env:` para evitar inyección en shell.

### 1. `branch-guard` (`.github/workflows/branch-guard.yml`)

- **Función:** Verifica la rama origen (`head_ref`) y la rama destino (`base_ref`) del Pull Request.
- **Únicas rutas permitidas:**
  - `feature/*` → `dev`
  - `dev` → `test`
  - `test` → `main`
- **Qué bloquea:** `feature/* → test` (`E03`), `feature/* → main` (`E04`), `dev → main` (`E05`) y cualquier otra combinación.

### 2. `security-scan` y `notify-telegram` (`.github/workflows/security-scan.yml`)

- **Job requerido: `security-scan`**
  - Descarga el código del PR y hace un **segundo checkout de la rama base en `.trusted/`**.
  - Ejecuta nuestro modelo de minería de datos **SEMMA (`VulnMiner`)** **desde `.trusted/tools/vulnminer/vulnminer.py`** (así un PR malicioso jamás puede alterar el detector que lo audita).
  - Analiza únicamente los archivos modificados del PR (`--diff-base origin/<base>`), usando `--fail-on Alta` y `--min-confidence 0.60`, mapeando hallazgos a **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**.
  - **Códigos de salida:**
    - `0` (`PASS`): sin hallazgos bloqueantes → ✅ verde.
    - `1` (`FAIL`): hallazgo `Alta` o `Crítica` → ❌ bloquea el merge.
    - `2` (`ERROR`): fallo de ejecución o parámetro inválido → ❌ bloqueo preventivo (*fail-closed*).
  - Sube el artefacto `vulnminer-report` (`analisis.json` y `analisis.html`, retención 30 días) y publica el resumen sin código fuente en `$GITHUB_STEP_SUMMARY`.
- **Job NO requerido: `notify-telegram`** (`continue-on-error: true`)
  - Corre solo cuando `security-scan` falla (`código 1` o `2`).
  - Hace checkout **únicamente de la rama base** (nunca del código del PR), descarga `analisis.json` y ejecuta `scripts/notify_telegram.py` usando los GitHub Secrets `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID`.
  - Envía una alerta HTML con los 10 campos obligatorios (sin código fuente ni secretos). Si Telegram falla, registra el error sin exponer el token y termina con código `0`, de modo que **el merge sigue bloqueado** (`E12`).

### 3. `build-and-test` (`.github/workflows/build-and-test.yml`)

- **Matriz `build-service` (`auth-service` y `stego-service`):** en Node.js 20 ejecuta `npm ci`, `npm run build` (`tsc`) y `npm test` (pruebas unitarias nativas con claves efímeras).
- **Job agregador `build-and-test` (progresivo según la rama destino — Tabla 2):**
  - **En `dev`, `test` y `main`:** verifica que la matriz haya pasado, levanta el stack efímero con `scripts/ci_stack.sh up` (`auth-db` + `auth-service` + `stego-service`, generando `.env` desde `.env.example` y un `SERVICE_TOKEN` aleatorio sin imprimirlo) y ejecuta **pruebas de integración** (`scripts/test_integration.mjs`).
  - **Además en `test` y `main`:** ejecuta la suite completa `scripts/test_qa_api_auth.mjs` cubriendo contrato Postman y escenarios `T02`–`T12` (RBAC, N:M `409`, análisis LSB, Magic Bytes, anti-IDOR, revocación Zero Trust en vivo, fallo seguro `auth_unavailable` y bitácoras DLP sin secretos).
  - **Además en `main`:** valida que el origen sea `test`, comprueba que no haya `.env`/`*.pem`/`*.key`/`dist/`/`node_modules/` versionados, verifica integridad de archivos críticos y publica el manifiesto de liberación en `$GITHUB_STEP_SUMMARY`.
  - Al final (`if: always()`) siempre destruye los contenedores con `scripts/ci_stack.sh down`.

---

## Parte 4. Cómo subir cualquier cambio nuevo (copiar y pegar)

Como `dev`, `test` y `main` están protegidas por Rulesets, **todo cambio futuro** (código, pruebas o archivos `.md`) debe subirse así:

### Paso 1 — Crear tu rama `feature/*` desde `dev` y subir el cambio

```bash
# 1. Ir a dev y traer lo último de GitHub
git fetch --prune
git checkout dev
git pull origin dev

# 2. Crear una rama cuyo nombre empiece por feature/
git checkout -b feature/nombre-de-tu-cambio

# 3. (Haces tus cambios en los archivos) y revisas qué cambió
git status

# 4. Agregar archivos, hacer commit y subir tu rama
git add <ruta/de/tus/archivos>
git commit -m "feat: descripción clara de tu cambio"
git push -u origin feature/nombre-de-tu-cambio
```

### Paso 2 — Abrir Pull Request hacia `dev`

1. Entra a: `https://github.com/Jdquimbiulco/IntiLink/compare/dev...feature/nombre-de-tu-cambio?expand=1`
2. Confirma arriba a la izquierda que diga **`base: dev`** (nunca `main`) y dale a **`Create pull request`**.
3. Espera ~45 s a que `branch-guard`, `security-scan` y `build-and-test` salgan en **✅ verde** y dale a **`Merge pull request`**.

### Paso 3 — Promover hasta `test` y `main` (cuando quieras liberar)

1. **`dev` → `test`:** `https://github.com/Jdquimbiulco/IntiLink/compare/test...dev?expand=1` → `Create pull request` → esperar checks en verde → `Merge`.
2. **`test` → `main`:** `https://github.com/Jdquimbiulco/IntiLink/compare/main...test?expand=1` → `Create pull request` → esperar checks en verde → `Merge`.

---

## Parte 5. Guion de Demostración en Vivo frente al Docente (6–8 min)

### Antes de empezar (1 minuto antes de pasar)

1. En tu terminal, deja tu copia limpia en `dev`:
   ```bash
   git fetch --prune && git checkout dev && git pull origin dev
   ```
2. Abre estas **4 pestañas** en tu navegador:
   - **Pestaña 1:** `https://github.com/Jdquimbiulco/IntiLink`
   - **Pestaña 2:** `https://github.com/Jdquimbiulco/IntiLink/settings/rules` *(Rulesets activos)*
   - **Pestaña 3:** `https://github.com/Jdquimbiulco/IntiLink/pulls?q=is%3Apr` *(historial PRs #1–#12)*
   - **Pestaña 4:** **Telegram Web/Desktop** en el grupo **`Alertas de GitHub`**
3. Confirma que `TELEGRAM_CHAT_ID` en GitHub Secrets tiene el **ID real del grupo**.

---

### Acto 1 — Bloqueo de `push` directo en vivo (`E11`, ~30 s)

```bash
git checkout dev
git commit --allow-empty -m "demo: intento de push directo a dev"
git push origin dev
```

*(Saldrá en rojo `GH013: Repository rule violations found for refs/heads/dev`).*

Limpia enseguida tu rama local:

```bash
git reset --hard origin/dev
```

**Qué explicas en voz alta:**

> *"Primero demuestro el candado del servidor: aunque soy el dueño del repositorio, el Ruleset `protect-dev` con Bypass list vacía rechaza cualquier `push` directo con `GH013`. Todo cambio entra obligatoriamente por Pull Request."*

---

### Acto 2 — PR vulnerable en vivo: bloqueo de `VulnMiner` + alerta en Telegram (`E02`, ~1.5 min)

```bash
git checkout -b feature/demo-defensa dev
cat <<'EOF' > auth-service/src/utils/demoDefensa.ts
import { execSync } from "child_process";
import { pool } from "../config/db";

export function runDemoCmd(cmdParam: string): string {
  return execSync(`bash ./scripts/run.sh ${cmdParam}`).toString();
}

export async function findUserUnsafe(email: string) {
  const query = `SELECT * FROM users WHERE email = '${email}'`;
  const result = await pool.query(query);
  return result.rows;
}
EOF
git add auth-service/src/utils/demoDefensa.ts
git commit -m "demo: código vulnerable controlado para validar VulnMiner en vivo"
git push -u origin feature/demo-defensa
```

1. Abre: `https://github.com/Jdquimbiulco/IntiLink/compare/dev...feature/demo-defensa?expand=1`
2. Confirma **`base: dev` ← `compare: feature/demo-defensa`** y dale a **`Create pull request`**.

**Qué explicas MIENTRAS corren los checks (~35 s):**

> *"Subí una rama `feature/demo-defensa` con `Command Injection` (`execSync`) y `SQL Injection` por interpolación. En paralelo corren los 3 inspectores: `branch-guard` valida la ruta `feature/* -> dev`, `build-and-test` compila, corre pruebas unitarias y levanta Docker Compose para integración, y `security-scan` ejecuta nuestro modelo SEMMA `VulnMiner` desde `.trusted/` (copia de `dev`) solo sobre el `git diff` del PR."*

**Cuando termine (~35 s):**

- Señala `security-scan` en ❌ rojo (`código 1`) y el botón **`Merge pull request` bloqueado en gris**.
- Cambia a **Telegram (Pestaña 4)** y muestra la alerta que acaba de llegar en vivo con los 10 campos y sin código fuente ni secretos.

---

### Acto 3 — Corrección en vivo sobre el MISMO PR (`E10` + `E01`, ~1.5 min)

```bash
git rm auth-service/src/utils/demoDefensa.ts
git commit -m "fix: remediar vulnerabilidades detectadas por VulnMiner"
git push origin feature/demo-defensa
```

- Quédate en el mismo PR: el evento `synchronize` vuelve a disparar automáticamente los 3 checks.
- **Mientras corre (~40 s):** abre en la pestaña `Actions` del run anterior el artefacto `vulnminer-report` (`analisis.json` / `analisis.html`).
- **Al terminar:** muestra los **3 checks en ✅ verde**, `notify-telegram` en `Skipped`, y el botón **`Merge pull request` habilitado**.

---

### Acto 4 — Recorrido rápido por las demás evidencias ya registradas (~2 min)

En la **Pestaña 3 (`Pull requests`)** muestra en 10 segundos cada escenario restante:

1. **Ramas prohibidas (`E03`, `E04`, `E05`):** PRs **#3**, **#4** y **#5** bloqueados por `branch-guard`.
2. **Fallo de pruebas (`E09`):** PR **#6** (`security-scan` ✅, `build-and-test` ❌ por prueba unitaria fallida).
3. **Error del modelo código `2` (`E08`):** PR **#7** (bloqueo preventivo + alerta de error en Telegram).
4. **Fallo de Telegram (`E12`):** log del re-run de `notify-telegram` en el PR **#2** (`[WARN] Error HTTP 400...` sin exponer token y sin desbloquear el PR).
5. **Promoción `dev -> test` (`E06`) y `test -> main` (`E07`):** PRs **#8/#11** (suite QA `T01`–`T12` en `test`) y PRs **#9/#12** (validación final + tag `v2.0.0` en `main`).

---

### Limpieza después de terminar la defensa

```bash
git checkout dev
git branch -D feature/demo-defensa
git push origin --delete feature/demo-defensa
```
