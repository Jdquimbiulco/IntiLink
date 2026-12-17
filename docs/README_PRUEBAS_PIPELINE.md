# Guía de pruebas y promociones del pipeline

Este documento explica qué se ejecuta en cada Pull Request (PR), dónde está cada
prueba, qué valida y cómo se generan los reportes de VulnMiner.

## 1. Flujo de ramas

La promoción obligatoria es:

```text
feature/* -> dev -> test -> main
```

Cada flecha representa un PR hacia la rama indicada. Los tres checks requeridos
se ejecutan en cada destino: `branch-guard`, `security-scan` y
`build-and-test`. Los Rulesets bloquean el merge si falla un check requerido o
falta la revisión exigida.

| PR hacia | Origen permitido | Pruebas que se agregan en esta etapa |
| --- | --- | --- |
| `dev` | `feature/*` | Compilación y unitarias de los servicios modificados; integración si cambian servicios o su entorno |
| `test` | `dev` | Lo anterior, más pruebas funcionales, de API, autenticación y autorización cuando los cambios las afectan |
| `main` | `test` | Lo anterior, más validación final de liberación |

El análisis de VulnMiner y la validación del flujo de ramas también se ejecutan
en los tres destinos.

## 2. Checks comunes a los tres destinos

### `branch-guard`

Workflow: [branch-guard.yml](../.github/workflows/branch-guard.yml).

Comprueba que el PR siga la promoción permitida:

- `feature/* -> dev`
- `dev -> test`
- `test -> main`

Por ejemplo, un PR `feature/algo -> main` o `dev -> main` no es válido.

### `security-scan`

Workflow: [security-scan.yml](../.github/workflows/security-scan.yml).

Ejecuta VulnMiner contra los cambios del PR desde la raíz del repositorio. El
detector se obtiene de la rama destino en `.trusted/`, de modo que el código
del PR no pueda cambiar el analizador que lo revisa. Revisa rutas añadidas,
modificadas o renombradas en cualquier carpeta que contenga una extensión
reconocida (incluidos `.github/` y `tools/`), pero no vuelve a clasificar
archivos que no cambiaron en el delta del PR. Para conservar contexto, el
contenido completo de cada archivo cambiado se analiza; no únicamente las
líneas añadidas. La política bloquea hallazgos de severidad Alta o Crítica con
confianza mínima de `0.60`.

### `build-and-test`

Workflow: [build-and-test.yml](../.github/workflows/build-and-test.yml).

El workflow se activa al abrir un PR y cada vez que se actualiza con commits
(evento `synchronize`). Primero compara el contenido del PR con la rama destino.
Una matriz ejecuta por separado, en Node.js 20, solo los servicios modificados:

1. `npm ci`: instala exactamente las dependencias del lockfile.
2. `npm run build`: compila TypeScript.
3. `npm test`: ejecuta las pruebas unitarias del servicio.

Si el PR cambia `auth-service/`, ejecuta esa matriz para AUTH; si cambia
`stego-service/`, ejecuta STEGO. Si cambia ambos, ejecuta ambos. Los cambios al
workflow `build-and-test.yml` fuerzan las dos matrices y las demás pruebas
unitarias. Si cambia `tools/vulnminer/`, también ejecuta `pytest` sobre
`tools/vulnminer/tests/`. Los cambios solo de documentación no vuelven a
compilar ni ejecutar las unitarias de los servicios.

La integración se ejecuta cuando cambia un servicio, `scripts/` o
`docker-compose.yml`. En PRs a `test` y `main`, la suite funcional/API/auth se
ejecuta cuando cambia un servicio, su propio script, el stack de CI, Compose o
la colección Postman. El control final de liberación a `main` sigue ejecutándose
siempre. Así, al subir un nuevo commit a la rama del PR, GitHub vuelve a
comparar el PR actualizado con la rama destino y ejecuta las suites afectadas;
omite las no relacionadas. No se agrega un evento `push` separado que duplique
las ejecuciones.

## 3. Qué comprueba cada suite

### Pruebas unitarias — todos los PRs

- [auth.unit.test.js](../auth-service/tests/auth.unit.test.js): hash y
  verificación de contraseñas Argon2id; firma y validación JWT RS256; rechazo
  de tokens alterados, claves ajenas, cabeceras Bearer inválidas y tokens de
  servicio incorrectos; validaciones básicas del controlador de autenticación.
- [stego.unit.test.js](../stego-service/tests/stego.unit.test.js): rechazo de
  formatos, tamaños y Magic Bytes inválidos; clasificación LSB de imágenes
  limpias y sospechosas; cuarentena; control de propiedad anti-IDOR; validación
  de JWT, expiración y audiencia.

### Pruebas de integración — todos los PRs

Archivo: [test_integration.mjs](../scripts/test_integration.mjs).

Comprueba con los servicios levantados que:

1. AUTH y STEGO respondan en `/health`.
2. AUTH se integre con PostgreSQL: login, emisión de JWT RS256 y lectura del
   perfil y roles activos.
3. STEGO se integre con AUTH por el canal interno HTTPS, verifique el JWT y
   persista/recupere el resultado de análisis.

### Pruebas funcionales, API y seguridad — PRs hacia `test` y `main`

Archivo: [test_qa_api_auth.mjs](../scripts/test_qa_api_auth.mjs). Esta suite no
se ejecuta en PRs hacia `dev`.

Incluye estos escenarios:

| Escenario | Qué valida |
| --- | --- |
| Contrato Postman | Que la colección incluya los endpoints principales de AUTH, usuarios, roles y STEGO |
| T02–T03: autenticación | Rechazo de login inválido, login válido y rechazo de JWT sin autorización o con firma alterada |
| T05–T06: API y roles | Lectura y creación de usuarios/asignaciones, relación `user_roles` y respuesta `409` para duplicados |
| T04: autorización RBAC | Que un usuario `USER` no pueda acceder a operaciones administrativas ni analizar imágenes |
| T09–T10: funcionalidad STEGO | Resultado de imágenes limpias/sospechosas, cuarentena, rechazo de formatos y Magic Bytes inválidos |
| T11: anti-IDOR | El propietario puede leer su resultado; otro usuario recibe `403`; un ID inexistente recibe `404` |
| T07: Zero Trust | La revocación del rol se aplica inmediatamente, aunque el JWT del analista siga vigente |
| T08 y T12: fallo seguro y DLP | Si AUTH no está disponible, STEGO deniega; los logs registran auditoría sin claves, credenciales ni JWT completos |

En CI, `CI_TEST_DOCKER_CONTROLS=true` habilita los escenarios T08 y T12, que
pausan temporalmente AUTH y revisan los logs. La prueba restaura el servicio en
un bloque de limpieza incluso si una aserción falla.

## 4. Validación adicional al PR hacia `main`

Además de las suites anteriores, el workflow exige que el origen del PR sea
`test`. Comprueba que no haya `.env`, claves `.pem`/`.key`, `node_modules` ni
`dist` versionados, y que estén presentes archivos protegidos como los
workflows, `CODEOWNERS` y el modelo de VulnMiner.

Finalmente, escribe en el resumen de Actions las versiones de `auth-service`,
`stego-service` y VulnMiner. Esta validación **no incrementa versiones ni crea
automáticamente una etiqueta Git**; el etiquetado de la versión estable es un
paso separado después de aprobar y fusionar el PR.

## 5. Cómo ejecuta VulnMiner

En el workflow, el job `security-scan`:

1. Descarga el código del PR y hace otro checkout de la rama destino en
   `.trusted/`.
2. Instala las dependencias Python de VulnMiner.
3. Ejecuta el analizador confiable sobre el repositorio, limitando el análisis
   a los archivos cambiados respecto a la rama base:

   ```bash
   python .trusted/tools/vulnminer/vulnminer.py scan . \
     --diff-base "origin/${BASE}" \
     --commit "${SHA}" \
     --branch-source "${HEAD}" \
     --branch-target "${BASE}" \
     --pr-number "${PR}" \
     --fail-on Alta \
     --min-confidence 0.60 \
     --include-snippets \
     --format json,html \
     --output ./reportes
   ```

4. Genera `reportes/analisis.json` y `reportes/analisis.html`. El artefacto
   `vulnminer-report` se intenta subir incluso cuando falla el escaneo y se
   conserva 30 días. El HTML muestra la ruta, el número de línea y, al expandir
   **Ver Evidencia Técnica**, el fragmento de código donde se detectó el patrón.
   La opción también incluye la evidencia en el JSON. Se descarga desde la
   ejecución del workflow en la pestaña **Actions** del PR.

Resultados del comando:

| Código | Estado | Efecto |
| ---: | --- | --- |
| `0` | `PASS` | No hay hallazgos bloqueantes; el check puede quedar verde |
| `1` | `FAIL` | Hallazgo bloqueante según severidad; falla `security-scan` |
| `2` | `ERROR` | El análisis no pudo completarse; falla de forma preventiva |

El job de Telegram intenta notificar cuando falla `security-scan`, pero la
notificación no es un check requerido y no sustituye ni cambia el resultado del
escaneo. Si falta VulnMiner en la rama base, el workflow genera un JSON de error;
puede no existir HTML en ese caso.

VulnMiner acepta código en Python, JavaScript/TypeScript, C/C++, C#, Java/Kotlin,
Scala, Go, Rust, PHP, Ruby, Swift, Dart y otros formatos listados en su
[README](../tools/vulnminer/README.md). La extracción es léxica y el modelo no se
ha entrenado ni evaluado con igual cobertura en todos esos lenguajes: las
muestras etiquetadas se concentran en Python, Java, JavaScript y TypeScript.
Para C/C++ hay firmas estáticas adicionales para SQL dinámico, copia a búfer
fijo, formato de `printf`, uso tras `delete`, concatenación de rutas, acceso a
`std::array` y `rand()` usado en códigos de acceso. Se reportan como
`static_signature` con confianza `0.80`. Son patrones concretos, no análisis
completo de flujo de datos; para los demás casos y lenguajes, que un archivo
sea procesado no garantiza la misma precisión de clasificación.

Para conocer las opciones del CLI, la lista completa de extensiones y el formato de los reportes, consulta
[tools/vulnminer/README.md](../tools/vulnminer/README.md).

## 6. Ejecución local

Requisitos: Node.js 20, Docker Compose y Python 3.11 para reproducir el análisis
de seguridad. Ejecuta los comandos desde la raíz del repositorio.

### Build y pruebas unitarias

```bash
npm --prefix auth-service ci
npm --prefix auth-service run build
npm --prefix auth-service test

npm --prefix stego-service ci
npm --prefix stego-service run build
npm --prefix stego-service test
```

### Integración y suite funcional

Con Docker en ejecución, usa Git Bash, WSL o una terminal Linux/macOS:

```bash
bash scripts/ci_stack.sh up
node --test scripts/test_integration.mjs
CI_TEST_DOCKER_CONTROLS=true node --test scripts/test_qa_api_auth.mjs
```

`ci_stack.sh up` crea los `.env` desde las plantillas si faltan, establece el
token interno efímero cuando encuentra el marcador de ejemplo y espera a que el
stack esté listo. Para limpiar el stack local:

```bash
bash scripts/ci_stack.sh down
```

**Atención:** `down` elimina también los volúmenes de Docker y los datos locales
de la base de datos.

### Análisis local con VulnMiner

Instala sus dependencias y asegúrate de tener disponible la referencia remota
que usarás como base:

```bash
python -m pip install -r tools/vulnminer/requirements.txt
git fetch origin dev
python tools/vulnminer/vulnminer.py scan . \
  --diff-base origin/dev \
  --fail-on Alta \
  --min-confidence 0.60 \
  --format json,html \
  --output ./reportes
```

Para simular una promoción a `test` o `main`, usa `origin/test` u `origin/main`
como valor de `--diff-base`, respectivamente. El comando local reproduce el
escaneo incremental; GitHub Actions además añade los metadatos del PR y usa la
copia confiable de VulnMiner de la rama destino.

## 7. Archivos principales

| Área | Archivo |
| --- | --- |
| Reglas de promoción | [branch-guard.yml](../.github/workflows/branch-guard.yml) |
| VulnMiner y artefactos | [security-scan.yml](../.github/workflows/security-scan.yml) |
| Build, unitarias e integración | [build-and-test.yml](../.github/workflows/build-and-test.yml) |
| QA de API, funcionalidad y autorización | [test_qa_api_auth.mjs](../scripts/test_qa_api_auth.mjs) |
| Pruebas de integración | [test_integration.mjs](../scripts/test_integration.mjs) |
| Guía manual T01–T12 | [guia_pruebas_T01_T12.md](guia_pruebas_T01_T12.md) |
| Reglas, checks y Rulesets | [devsecops.md](devsecops.md) |
