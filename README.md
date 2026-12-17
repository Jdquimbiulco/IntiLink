# 🛡️ IntiLink — Microservicios Seguros + Pipeline DevSecOps

**Universidad de las Fuerzas Armadas ESPE** · Departamento de Ciencias de la Computación
**Materia:** Desarrollo de Software Seguro · **Proyecto Integrador:** Primer y Segundo Parcial

IntiLink es un backend de dos microservicios REST (**AUTH** y **STEGO**) construido con enfoque **Zero Trust**, **Secure by Design** y **Shift Left**. Cada Pull Request pasa por un pipeline **DevSecOps** en GitHub Actions que usa **VulnMiner**, un modelo de minería de datos (metodología **SEMMA**), para detectar vulnerabilidades antes de integrar el código.

---

## 📌 Contenido

1. [Arquitectura](#-arquitectura)
2. [Puesta en marcha](#-puesta-en-marcha)
3. [APIs](#-apis)
4. [Pipeline DevSecOps](#-pipeline-devsecops)
5. [Pruebas automatizadas](#-pruebas-automatizadas)
6. [Evidencias E01–E12](#-evidencias-e01e12)
7. [Documentación](#-documentación)

---

## 🏗️ Arquitectura

```mermaid
flowchart LR
    C[Cliente REST] -->|login| A[AUTH :4000]
    A --> DB[(PostgreSQL)]
    C -->|Bearer JWT + imagen| S[STEGO :5000]
    S -->|HTTPS :4001 + x-service-token| A
    A -.->|genera claves| K[(volumen jwt_keys)]
    K -.->|solo lectura| S
```

| Servicio | Responsabilidad | Seguridad clave |
| :--- | :--- | :--- |
| **AUTH** (`:4000`) | Usuarios, roles (N:M) y decisiones RBAC | Argon2id, JWT **RS256** de 15 min, rate limit en login |
| **STEGO** (`:5000`) | Análisis LSB de imágenes PNG/BMP | Valida Magic Bytes, MIME y tamaño; consulta a AUTH en cada petición |
| **auth-db** | PostgreSQL 15 | Solo accesible por AUTH |

**Principios aplicados:**
- **Zero Trust:** STEGO verifica el JWT localmente **y además** pide a AUTH la autorización vigente. Revocar un rol bloquea al usuario en la siguiente petición, aunque su JWT no haya expirado.
- **Fallo seguro:** si AUTH no responde, STEGO deniega (`403 auth_unavailable`).
- **Mínimo privilegio:** STEGO no accede a la base de datos ni a la clave privada.
- **Sin secretos en el repo:** los `.env` y las claves `.pem` no se versionan; las claves JWT/TLS se generan al arrancar dentro del volumen `jwt_keys`.
- **Bitácoras DLP:** los logs `[AUDIT]` enmascaran tokens y nunca muestran contraseñas ni claves.

| Acción | ADMIN | ANALYST | USER |
| :--- | :---: | :---: | :---: |
| Administrar usuarios, roles y asignaciones | ✅ | ❌ | ❌ |
| Consultar perfil propio | ✅ | ✅ | ✅ |
| Analizar imágenes en STEGO | ✅ | ✅ | ❌ |
| Consultar resultado propio | ✅ | ✅ | ❌ |

---

## 🚀 Puesta en marcha

**Requisitos:** Docker 20.10+, Docker Compose 2+, Node.js 20 (para pruebas locales) y Python 3.11 (para VulnMiner).

```bash
git clone https://github.com/Jdquimbiulco/IntiLink.git
cd IntiLink

# Crea los .env desde las plantillas, genera un SERVICE_TOKEN aleatorio y levanta todo
bash scripts/ci_stack.sh up      # espera a que los 3 contenedores estén "healthy"
bash scripts/ci_stack.sh status
bash scripts/ci_stack.sh down    # detiene y borra volúmenes
```

> Las tablas, los roles (`ADMIN`, `ANALYST`, `USER`) y el usuario administrador inicial se crean automáticamente con la migración [`001_init.sql`](auth-service/src/migrations/001_init.sql) al arrancar AUTH.

Si prefieres hacerlo a mano: copia `auth-service/.env.example` y `stego-service/.env.example` a `.env`, reemplaza `SERVICE_TOKEN` por el mismo valor aleatorio en ambos (`openssl rand -hex 32`) y ejecuta `docker compose up -d --build`.

---

## 📡 APIs

**AUTH — `http://localhost:4000`**

| Método | Ruta | Acceso | Descripción |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/login` | Público (10/min) | Inicia sesión y emite JWT |
| `GET` | `/api/auth/profile` | Autenticado | Datos y roles vigentes |
| `POST` | `/api/auth/logout` | Autenticado | Cierre de sesión |
| `POST · GET · PATCH` | `/api/users` | `ADMIN` | Gestión de usuarios |
| `POST · GET · PATCH` | `/api/roles` | `ADMIN` | Gestión de roles |
| `POST · GET · DELETE` | `/api/user-roles` | `ADMIN` | Asignar / revocar roles (`409` si está duplicado) |
| `POST` | `:4001/internal/authorization/check` | Solo STEGO | Decisión RBAC en tiempo real (puerto no publicado) |

**STEGO — `http://localhost:5000`**

| Método | Ruta | Acceso | Descripción |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/steganography/analyze` | `ADMIN`, `ANALYST` | Analiza la imagen enviada en el campo `file` |
| `GET` | `/api/steganography/results/:id` | Dueño del análisis | Consulta un resultado (anti-IDOR) |

**Detección LSB:** `anomaly_score = min(1, |ratio − 0.5| × 10)`. Con `≥ 0.75` la imagen queda como `sospechoso` y va a **cuarentena**; con `≥ 0.40` se emite una `advertencia`.

Especificaciones completas: [openapi-auth.yaml](docs/openapi-auth.yaml), [openapi-stego.yaml](docs/openapi-stego.yaml) y la [colección Postman](postman/IntiLink.postman_collection.json).

---

## 🔄 Pipeline DevSecOps

**Flujo obligatorio de ramas:** `feature/*` → `dev` → `test` → `main`. Nadie puede hacer `push` directo a `dev`, `test` ni `main`: los **Repository Rulesets** exigen Pull Request y que pasen los 3 checks.

```mermaid
flowchart LR
    PR[Pull Request] --> BG[branch-guard]
    PR --> SS[security-scan / VulnMiner]
    PR --> BT[build-and-test]
    SS -->|falla| TG[notify-telegram]
    BG & SS & BT --> M{¿Todo en verde?}
    M -->|sí| OK[Merge permitido]
    M -->|no| NO[Merge bloqueado]
```

| Check | Qué valida |
| :--- | :--- |
| `branch-guard` | Solo permite `feature/* → dev`, `dev → test` y `test → main` |
| `security-scan` | Ejecuta **VulnMiner** sobre los archivos cambiados (`git diff`) desde una copia confiable de la rama base (`.trusted/`), así un PR no puede alterar el detector. Publica el reporte `vulnminer-report` (JSON + HTML) |
| `build-and-test` | Compila y ejecuta las pruebas que corresponden a cada rama (tabla de abajo) |
| `notify-telegram` | Envía la alerta al grupo del equipo si `security-scan` falla. **No es requerido:** si Telegram falla, el merge sigue bloqueado |

**Códigos de salida de VulnMiner:** `0` sin hallazgos bloqueantes · `1` vulnerabilidad de severidad Alta/Crítica (bloquea) · `2` error de ejecución (bloqueo preventivo).

**Controles por rama destino (Tabla 2 del enunciado):**

| Control | `dev` | `test` | `main` |
| :--- | :---: | :---: | :---: |
| Validación de ramas | ✅ | ✅ | ✅ |
| Compilación TypeScript | ✅ | ✅ | ✅ |
| Modelo de minería de datos (VulnMiner) | ✅ | ✅ | ✅ |
| Pruebas unitarias | ✅ | ✅ | ✅ |
| Pruebas de integración | ✅ | ✅ | ✅ |
| Pruebas funcionales, de API y de autenticación/autorización | — | ✅ | ✅ |
| Validación final (origen `test`, sin secretos versionados, archivos críticos intactos) | — | — | ✅ |
| Reporte + notificación Telegram | ✅ | ✅ | ✅ |

**Configuración en GitHub (ya aplicada):** secretos `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID`, rulesets `protect-dev`, `protect-test` y `protect-main`, y [`CODEOWNERS`](.github/CODEOWNERS) para workflows, `tools/vulnminer/` y `scripts/`.

**Versiones:** `v1.0.0` (Primer Parcial) y `v2.0.0` (Segundo Parcial, pipeline DevSecOps completo).

---

## 🧪 Pruebas automatizadas

| Suite | Archivo | Qué cubre |
| :--- | :--- | :--- |
| Unitarias AUTH | [auth.unit.test.js](auth-service/tests/auth.unit.test.js) | Argon2id, JWT RS256, middlewares y token de servicio |
| Unitarias STEGO | [stego.unit.test.js](stego-service/tests/stego.unit.test.js) | Detección LSB, Magic Bytes, cuarentena y anti-IDOR |
| Integración | [test_integration.mjs](scripts/test_integration.mjs) | Salud, AUTH ↔ PostgreSQL y STEGO ↔ AUTH por HTTPS |
| Funcionales / API / Auth | [test_qa_api_auth.mjs](scripts/test_qa_api_auth.mjs) | Escenarios **T01–T12**: RBAC, N:M, revocación en vivo, fallo seguro, IDOR y bitácoras sin secretos |

```bash
# Unitarias
(cd auth-service && npm ci && npm run build && npm test)
(cd stego-service && npm ci && npm run build && npm test)

# Integración + funcionales (requiere Docker)
bash scripts/ci_stack.sh up
node --test scripts/test_integration.mjs
CI_TEST_DOCKER_CONTROLS=true node --test scripts/test_qa_api_auth.mjs
bash scripts/ci_stack.sh down

# Escaneo local con VulnMiner
pip install -r tools/vulnminer/requirements.txt
python tools/vulnminer/vulnminer.py scan . --diff-base dev --fail-on Alta --min-confidence 0.60 --format json,html --output reportes
```

---

## ✅ Evidencias E01–E12

Los 12 escenarios de la Tabla 3 se ejecutaron en GitHub real (PRs #1 a #9). El detalle con enlaces está en [registro_evidencias_E01_E12.md](docs/registro_evidencias_E01_E12.md).

| ID | Escenario | Resultado |
| :---: | :--- | :--- |
| E01 | PR `feature → dev` limpio | Merge habilitado |
| E02 | PR con vulnerabilidad | Bloqueado + alerta en Telegram |
| E03 · E04 · E05 | `feature → test`, `feature → main`, `dev → main` | Bloqueados por `branch-guard` |
| E06 · E07 | `dev → test` y `test → main` | Promoción aprobada |
| E08 | Error del modelo (código 2) | Bloqueo preventivo |
| E09 | Falla una prueba automatizada | Bloqueado por `build-and-test` |
| E10 | Corrección en el mismo PR | Pasa de rojo a verde |
| E11 | `git push` directo a `dev` | Rechazado (`GH013`) |
| E12 | Falla el envío a Telegram | Se registra en el log y el merge sigue bloqueado |

---

## 📚 Documentación

| Documento | Contenido |
| :--- | :--- |
| [devsecops.md](docs/devsecops.md) | Detalle del pipeline, códigos de salida, secretos y rulesets |
| [guia_github_ui_y_escenarios_E01_E12.md](docs/guia_github_ui_y_escenarios_E01_E12.md) | Paso a paso de configuración en GitHub y cómo reproducir cada escenario |
| [registro_evidencias_E01_E12.md](docs/registro_evidencias_E01_E12.md) | Trazabilidad de PRs y evidencias |
| [README_PRUEBAS_PIPELINE.md](docs/README_PRUEBAS_PIPELINE.md) | Explicación de las pruebas por etapa, su ubicación y la ejecución de VulnMiner |
| [arquitectura.md](docs/arquitectura.md) · [ERD.md](docs/ERD.md) | Arquitectura y modelo de datos |
| [matriz_riesgos.md](docs/matriz_riesgos.md) | Activos, amenazas y controles (ISO/IEC 27001 / 27034) |
| [guia_pruebas_T01_T12.md](docs/guia_pruebas_T01_T12.md) | Guía manual de las pruebas funcionales |
| [incidente-secretos-historial.md](docs/incidente-secretos-historial.md) | Registro del incidente de secretos en el historial y su remediación |
| [tools/vulnminer/README.md](tools/vulnminer/README.md) | Modelo SEMMA, dataset y uso del CLI |

---

## 👥 Equipo

`@Jdquimbiulco` · `@StevenDev77` · `@Pa004` — Universidad de las Fuerzas Armadas ESPE, diciembre 2026.
