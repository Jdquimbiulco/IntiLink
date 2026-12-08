# Guía Paso a Paso: Configuración Manual en GitHub UI y Ejecución de Escenarios E01–E12

Esta guía cubre **todo lo que debe configurarse manualmente en la interfaz web de GitHub** (Secrets y Repository Rulesets) y la **receta exacta para ejecutar y recolectar las evidencias** de los 12 escenarios obligatorios (`E01` a `E12`) y la participación individual del equipo para la entrega y defensa del **Segundo Parcial**.

---

## Parte 1. Configuración Manual en GitHub UI (Obligatoria)

> **¿Por qué se hace manualmente en la interfaz web de GitHub?**  
> Los valores de `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` son credenciales sensibles. Ingresarlos directamente en *GitHub Settings -> Secrets* garantiza que **jamás pasen por archivos del proyecto, historial de terminal ni chats**, quedando cifrados en GitHub Actions. Asimismo, los *Repository Rulesets* son políticas administrativas del servidor GitHub que no residen en archivos del repositorio.

### Paso 1.1 — Crear el Bot de Telegram y obtener `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID`

1. En Telegram, abre conversación con **`@BotFather`** y envía `/newbot`.
2. Asígnale un nombre (ej. `IntiLink DevSecOps Bot`) y un usuario terminado en `bot`.
3. `@BotFather` te entregará el token HTTP API. **Guárdalo temporalmente sin pegarlo en ningún archivo del repositorio.**
4. Crea un grupo de Telegram con los integrantes del equipo (o canal de alertas), agrega el bot al grupo y envía un mensaje de prueba en el grupo (por ejemplo: `hola`).
5. Para consultar el `chat_id` numérico del grupo (suele empezar con `-` en grupos, ej. `-100...` o `-45...`), abre en tu navegador (reemplazando `<TU_TOKEN>` localmente y cerrando la pestaña al terminar):
   `https://api.telegram.org/bot<TU_TOKEN>/getUpdates`
6. Ubica el campo `"chat":{"id": -XXXXXXXXX}` y copia ese número (incluyendo el signo `-` si es negativo).

### Paso 1.2 — Registrar los Secrets en GitHub Actions

1. Entra a `https://github.com/Jdquimbiulco/IntiLink` -> pestaña **`Settings`**.
2. En el menú lateral izquierdo, abre **`Secrets and variables`** -> **`Actions`**.
3. En la pestaña **`Secrets`**, haz clic en **`New repository secret`**:
   - **Name:** `TELEGRAM_BOT_TOKEN`
   - **Secret:** *(pega el token entregado por `@BotFather`)* -> clic en **`Add secret`**.
4. Haz clic nuevamente en **`New repository secret`**:
   - **Name:** `TELEGRAM_CHAT_ID`
   - **Secret:** *(pega el ID numérico del grupo/canal)* -> clic en **`Add secret`**.

### Paso 1.3 — Configurar los 3 Repository Rulesets (`dev`, `test`, `main`)

1. En el repositorio de GitHub, ve a **`Settings`** -> menú izquierdo **`Rules`** -> **`Rulesets`**.
2. Haz clic en **`New ruleset`** -> **`New branch ruleset`**.
3. Crea los **tres rulesets** siguientes (asegúrate de poner **`Enforcement status: Active`** en cada uno):

| Parámetro en GitHub UI | Ruleset 1: `protect-dev` | Ruleset 2: `protect-test` | Ruleset 3: `protect-main` |
| :--- | :--- | :--- | :--- |
| **Ruleset Name** | `protect-dev` | `protect-test` | `protect-main` |
| **Enforcement status** | **Active** | **Active** | **Active** |
| **Bypass list** | *(Vacía — nadie debe saltarse las reglas)* | *(Vacía)* | *(Vacía)* |
| **Target branches** | `Add target` -> `Include by pattern` -> `dev` | `Include by pattern` -> `test` | `Include by pattern` -> `main` (o `Include default branch`) |
| **Restrict deletions** | Activado | Activado | Activado |
| **Block force pushes** | Activado | Activado | Activado |
| **Require a pull request before merging** | Activado | Activado | Activado |
| ↳ *Required approvals* | `1` | `1` | `1` (o `2` para producción) |
| ↳ *Dismiss stale PR approvals when new commits are pushed* | Activado | Activado | Activado |
| ↳ *Require review from Code Owners* | **Activado** | **Activado** | **Activado** |
| ↳ *Require conversation resolution before merging* | Activado | Activado | Activado |
| **Require status checks to pass** | **Activado** | **Activado** | **Activado** |
| ↳ *Require branches to be up to date before merging* | Activado | Activado | Activado |
| ↳ **Add checks** *(escribir nombre exacto)* | `branch-guard`<br>`security-scan`<br>`build-and-test` | `branch-guard`<br>`security-scan`<br>`build-and-test` | `branch-guard`<br>`security-scan`<br>`build-and-test` |

> **Nota sobre la búsqueda de checks al crear el Ruleset:** GitHub autocompleta los nombres `branch-guard`, `security-scan` y `build-and-test` en cuanto hayan corrido al menos una vez en un Pull Request. Si aún no aparecen en el buscador, abre primero el PR de `feature/automated-tests-and-ci-controls -> dev` (Escenario `E01`), espera 1 minuto a que corran los 3 workflows, y agrégalos inmediatamente en `Add checks`. **No agregues `notify-telegram` como check requerido.**

### Paso 1.4 — Limpiar ramas temporales antiguas del remoto

Para que en GitHub solo existan las ramas del modelo (`main`, `dev`, `test` y `feature/*`), elimina la rama de trabajo previa cuando ya no la necesites:

```bash
git push origin --delete chore/devsecops-pipeline
```

---

## Parte 2. Participación Individual Obligatoria del Equipo (Sección 7.4 del PDF)

La rúbrica exige explícitamente que **todos los integrantes (`@Jdquimbiulco`, `@StevenDev77`, `@Pa004`) trabajen en ramas `feature/*` independientes creadas desde `dev`, con commits y Pull Requests propios registrados en GitHub**:

1. **Integrante 1 (`@Jdquimbiulco`):** sube la rama actual `feature/automated-tests-and-ci-controls` (creada desde `dev`) y abre el PR hacia `dev` (sirve directamente como **`E01`**).
2. **Integrante 2 (`@StevenDev77`):** actualiza `dev` (`git checkout dev && git pull origin dev`), crea su rama `git checkout -b feature/mejora-validacion-o-docs`, realiza una mejora real (por ejemplo, casos adicionales de prueba, documentación de evidencias o mejoras no disruptivas en un microservicio), hace commit con su cuenta de GitHub, sube la rama y abre su PR `feature/* -> dev`.
3. **Integrante 3 (`@Pa004`):** actualiza `dev`, crea su propia rama `feature/*` (por ejemplo, puede protagonizar el escenario **`E02` + `E10`**: abre un PR `feature/* -> dev` con un hallazgo que el modelo bloquea y notifica a Telegram, y luego sube en esa misma rama el commit correctivo que pasa en verde y se integra en `dev`).

---

## Parte 3. Receta de Ejecución y Evidencias para los 12 Escenarios (`E01`–`E12`)

Para cada escenario guarda en una carpeta de evidencias (o documento de entrega):
1. **Captura y URL del Pull Request** mostrando el estado de los checks y si el botón `Merge` está habilitado o bloqueado.
2. **URL de la ejecución en GitHub Actions** y descarga del artefacto **`vulnminer-report`** (`analisis.json` y `analisis.html`).
3. **Captura del mensaje recibido en Telegram** (en los escenarios donde falla `security-scan`).

### `E01` — PR `feature/* -> dev` sin vulnerabilidades (Habilita merge)
- **Cómo ejecutarlo:**
  ```bash
  git push -u origin feature/automated-tests-and-ci-controls
  ```
  Abre en GitHub el Pull Request con **base: `dev`** y **compare: `feature/automated-tests-and-ci-controls`**.
- **Resultado esperado:** `branch-guard` ✅, `security-scan` ✅ (`overall_result: PASS`, código `0`), `build-and-test` ✅ (unitarias + integración en Docker Compose). Tras aprobación de un compañero (`CODEOWNERS`), GitHub habilita y completa el merge hacia `dev`.

### `E03`, `E04` y `E05` — Bloqueo de promociones inválidas de ramas
- **`E03` (`feature/* -> test`):** Con cualquier rama `feature/*`, abre un PR apuntando a **base: `test`**. `branch-guard` falla con ❌ (`Desde 'test' solo se aceptan PRs provenientes de 'dev'`), bloqueando el merge. Toma captura/enlace y cierra el PR sin fusionar.
- **`E04` (`feature/* -> main`):** Abre un PR de `feature/*` hacia **base: `main`**. `branch-guard` (y `build-and-test`) fallan con ❌, bloqueando el merge. Toma captura/enlace y cierra el PR.
- **`E05` (`dev -> main`):** Cuando `dev` tenga al menos un commit por delante de `main`, abre un PR de `dev` hacia **base: `main`**. `branch-guard` falla con ❌ (`Hacia 'main' solo se aceptan PRs provenientes de 'test'`), bloqueando el merge. Toma captura/enlace y cierra el PR.

### `E02` y `E10` — PR `feature/* -> dev` con vulnerabilidad bloqueante (`E02`) + Corrección en nuevo commit (`E10`)
- **Paso A (`E02` — Bloqueo + Alerta Telegram):**
  1. Desde `dev`, crea una rama `git checkout -b feature/demo-vuln-detection`.
  2. Agrega temporalmente un archivo nuevo dentro de un microservicio (por ejemplo `auth-service/src/utils/demo_insecure_probe.ts`, sin importarlo en producción) que contenga patrones inseguros claros que `VulnMiner` clasifica con severidad `Alta`/`Crítica` (por ejemplo, construcción dinámica de consulta SQL concatenando entrada de usuario + `child_process.exec(req.query.cmd)` + evaluación dinámica `eval(userInput)` — **sin incluir ningún secreto real**).
  3. Verifica localmente antes de subir que `VulnMiner` devuelve código `1`:
     ```bash
     python3 tools/vulnminer/vulnminer.py scan . --diff-base dev --fail-on Alta --min-confidence 0.60 --format json --output /tmp/test-e02
     ```
  4. Haz commit, push de `feature/demo-vuln-detection` y abre el PR hacia `dev`.
  5. **Evidencia `E02`:** `security-scan` termina en ❌ (código `1`), el merge queda bloqueado por el Ruleset, se publica `vulnminer-report` y **llega la alerta HTML al grupo de Telegram** con los 10 campos obligatorios.
- **Paso B (`E10` — Corrección y re-evaluación automática):**
  1. En la **misma rama `feature/demo-vuln-detection`** (sin cerrar el PR), elimina el archivo inseguro (`git rm auth-service/src/utils/demo_insecure_probe.ts`) o reemplázalo por una función segura parametrizada, haz un nuevo commit y `git push`.
  2. **Evidencia `E10`:** El evento `synchronize` dispara automáticamente los workflows sobre el mismo PR; `security-scan` y `build-and-test` pasan a ✅ y el merge queda habilitado.

### `E09` — Fallo en pruebas automatizadas (Bloqueo de integración)
- **Cómo ejecutarlo:**
  1. Desde `dev`, crea `git checkout -b feature/demo-test-failure`.
  2. Modifica temporalmente una aserción en `auth-service/tests/auth.unit.test.js` (o el valor devuelto por `/health`), haz commit/push y abre PR hacia `dev`.
  3. **Evidencia `E09`:** `security-scan` pasa en ✅ (no es vulnerabilidad), pero `build-and-test` falla en ❌ y el Ruleset **bloquea la integración**. Revierte el fallo o cierra el PR tras guardar la evidencia.

### `E08` — Fallo en la ejecución del modelo -> Bloqueo preventivo (Código `2`)
- **Cómo ejecutarlo sin romper `dev`:**
  - `VulnMiner` devuelve **código `2` (`ERROR`)** ante parámetros o estado inválido de ejecución (por ejemplo, referencia `--diff-base` inexistente, modelo serializado ausente/corrupto en la copia evaluada o excepción interna).
  - En GitHub Actions puedes evidenciarlo en una rama de prueba temporal o verificando el manejo fail-closed del workflow: si en una rama base de prueba o ejecución controlada `vulnminer.py` recibe una condición de error (código `2`), `security-scan` falla en ❌ (`Error de ejecución del análisis`), bloquea preventivamente el merge y `notify-telegram` informa `Error de ejecución del análisis (bloqueo preventivo)`. *(Importante: nunca dejes roto `tools/vulnminer/` en `dev`, `test` ni `main`).*

### `E12` — Fallo en el envío de notificación por Telegram -> Registro en logs sin alterar el bloqueo del merge
- **Cómo ejecutarlo fácilmente en GitHub:**
  1. En `Settings -> Secrets and variables -> Actions`, cambia temporalmente `TELEGRAM_CHAT_ID` a un valor inexistente (ej. `000000000`).
  2. En un PR con vulnerabilidad bloqueante (o re-ejecutando con *Re-run failed jobs* el run fallido de `E02`), observa que:
     - `security-scan` sigue en ❌ y **el botón de Merge del PR permanece bloqueado**.
     - El job `notify-telegram` registra en sus logs el código de error HTTP devuelto por la API de Telegram (con el token redactado como `[REDACTED]`) y finaliza sin desbloquear el PR.
  3. Restaura inmediatamente el `TELEGRAM_CHAT_ID` real en GitHub Secrets.

### `E11` — Intento de `push` directo a rama protegida (`dev`, `test` o `main`) -> Rechazo por GitHub
- **Cómo ejecutarlo:**
  Con los Rulesets activos, intenta desde tu terminal hacer un push directo de un commit inocuo a `dev` (o `main`):
  ```bash
  git checkout dev
  git commit --allow-empty -m "test: intento de push directo para evidencia E11"
  git push origin dev
  # GitHub responderá: remote: error: GH013: Repository rule violations found for refs/heads/dev.
  git reset --hard origin/dev
  ```
- **Evidencia `E11`:** Captura de la salida de consola con el rechazo `GH013: Repository rule violations found` emitido por GitHub.

### `E06` — PR `dev -> test` con controles aprobados (Promoción habilitada)
- **Cómo ejecutarlo:**
  Una vez integrados los PRs `feature/*` en `dev`, abre en GitHub el Pull Request con **base: `test`** y **compare: `dev`**.
- **Resultado esperado:** Se ejecutan `branch-guard` ✅, `security-scan` ✅ y `build-and-test` ✅ (incluyendo ahora **pruebas unitarias + pruebas de integración + suite completa `test_qa_api_auth.mjs` con `T02`–`T12`**). Tras aprobación, fusiona hacia `test`.

### `E07` — PR `test -> main` con controles aprobados (Integración final a producción)
- **Cómo ejecutarlo:**
  Una vez actualizado `test`, abre en GitHub el Pull Request con **base: `main`** y **compare: `test`**.
- **Resultado esperado:** Pasan `branch-guard` ✅, `security-scan` ✅ y `build-and-test` ✅ (unitarias + integración + QA/API/RBAC/Zero-Trust/DLP + **Manifiesto de Validación Final de Liberación en `$GITHUB_STEP_SUMMARY`**). Tras las aprobaciones requeridas, fusiona en `main` y etiqueta la versión estable (`git tag -a v1.0.0 -m "..." && git push origin v1.0.0`).
