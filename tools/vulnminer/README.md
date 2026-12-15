# VulnMiner: Minería de Datos para Clasificación de Vulnerabilidades en Microservicios

**Universidad de las Fuerzas Armadas ESPE**  
**Departamento de Ciencias de la Computación**  
**Carrera de Ingeniería en Software**  
**Asignatura:** Desarrollo de Software Seguro  
**Docente:** Prof. Geovanny Cudco  
**Metodología:** SEMMA (*Sample, Explore, Modify, Model, Assess*)  
**Estándares de Seguridad:** OWASP Top 10:2025 y OWASP API Security Top 10:2023  
**Restricción Técnica:** Modelos de Machine Learning Supervisado Clásicos (**NO SE UTILIZAN LLMs**)

---

## 📋 Descripción del Proyecto
VulnMiner es una solución integral y ejecutable por línea de comandos (CLI) que aplica técnicas de minería de datos y aprendizaje automático supervisado para el análisis estático de seguridad en arquitecturas de microservicios.

La herramienta descubre archivos fuente y de configuración en todo el proyecto, incluidos archivos en la raíz y carpetas como `.github/`, `scripts/` y `tools/`. Lee código como texto y aplica extracción léxica y clasificación ML; no usa parsers AST específicos de cada lenguaje. El corpus SEMMA incluye ejemplos etiquetados de varios lenguajes y formatos, mientras que las firmas estáticas cubren patrones concretos de SQL injection, deserialización insegura, JWT sin verificación, validación TLS desactivada, XSS, rutas de archivo, secretos, criptografía débil, configuraciones de infraestructura y errores de memoria en C/C++. Estos hallazgos aparecen con `detection_method: "static_signature"`; las firmas no reemplazan análisis AST ni análisis de flujo de datos completo.

Extensiones reconocidas:

| Grupo | Extensiones |
| --- | --- |
| Python | `.py` |
| JavaScript / TypeScript | `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.vue` |
| C / C++ / C# | `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx`, `.cs` |
| JVM | `.java`, `.kt`, `.kts`, `.scala`, `.gradle` |
| Go / Rust | `.go`, `.rs` |
| Otros lenguajes | `.php`, `.rb`, `.swift`, `.dart`, `.m`, `.mm`, `.lua`, `.pl`, `.ex`, `.exs` |
| Scripts / infraestructura | `.sh`, `.bash`, `.zsh`, `.ps1`, `.psm1`, `.tf`, `.hcl`, `.sql` |
| Configuración / API | `.yml`, `.yaml`, `.json`, `.xml`, `.toml`, `.ini`, `.properties`, `.conf`, Dockerfile y definiciones OpenAPI |

El dataset SEMMA incorpora muestras controladas de **Python, Java, JavaScript, TypeScript, C, C++, C#, Go, PHP, Ruby, SQL, shell y formatos de configuración/infraestructura**. Los ejemplos adicionales están en `src/semma/multilang_samples.py`; no son código de producción ni sustituyen un corpus real amplio. La fase `sample` agrega esas muestras solo a `train`, preservando los conjuntos de validación y prueba existentes; `model` conserva el clasificador vigente si un candidato no lo supera por al menos 0.02 de Macro F1 de validación. En esta revisión, el candidato no superó ese control y no se reemplazó el modelo publicado. `Verificar` sigue fuera del entrenamiento y sirve como evaluación independiente, junto con firmas estáticas de alta confianza. La cobertura no implica igual precisión en todos los lenguajes: revise los hallazgos antes de usarlos como única barrera de seguridad.

---

## 📁 Estructura del Repositorio

```text
Seguro2P/
├── Modelo_mineria_datos.md          # Especificación oficial del laboratorio
├── INFORME_TECNICO.md               # Informe académico y técnico completo
├── README.md                        # Esta guía de uso e instalación
├── vulnminer.py                     # Punto de entrada ejecutable CLI
├── vulnminer.bat                    # Script para ejecución directa en Windows
├── data/
│   ├── raw/                         # Referencias de origen (SARD, OWASP Benchmark)
│   └── processed/
│       ├── dataset_vulnerabilidades.csv  # Dataset etiquetado regenerable con SEMMA
│       ├── train.csv, val.csv, test.csv  # Partición agrupada cercana a 70/15/15
│       ├── data_dictionary.json     # Diccionario de datos
│       └── cwe_owasp_mapping.json   # Correspondencias CWE <-> OWASP 2025/2023
├── notebooks/
│   └── semma_pipeline_completo.ipynb # Notebook interactivo de las 5 fases SEMMA
├── models/
│   ├── vulnerability_classifier.joblib # Modelo campeón serializado (SVM Calibrado)
│   ├── random_forest_model.joblib      # Modelo alternativo comparado
│   ├── logistic_regression_model.joblib# Modelo lineal comparado
│   ├── feature_pipeline.joblib         # Pipeline TF-IDF + Rasgos de Seguridad
│   ├── label_encoder.joblib            # Codificador de clases técnicas
│   └── model_metadata.json             # Métricas y metadatos del entrenamiento
├── reports/
│   ├── eval_metrics.json               # Métricas de evaluación en conjunto de prueba
│   └── figures/                        # Visualizaciones del análisis exploratorio y evaluación
│       ├── vulnerable_vs_safe.png
│       ├── language_distribution.png
│       ├── owasp_distribution.png
│       ├── owasp_api_distribution.png
│       ├── class_imbalance.png
│       ├── code_length_boxplot.png
│       └── confusion_matrix.png
├── src/
│   ├── semma/                          # Scripts de cada fase SEMMA
│   │   ├── sample.py
│   │   ├── explore.py
│   │   ├── modify.py
│   │   ├── model.py
│   │   └── assess.py
│   └── scanner/                        # Motor de auditoría e inferencia
│       ├── discovery.py                # Descubridor automático de microservicios
│       ├── extractor.py                # Extractor sintáctico de candidatos
│       ├── classifier.py               # Motor de inferencia ML
│       └── reporter.py                 # Generador de reportes Consola, JSON y HTML
└── test_microservices/                 # Proyecto de prueba para validación y evaluación
    ├── docker-compose.yml
    ├── api-gateway/                    # Microservicio Express / Node
    ├── user-service/                   # Microservicio NestJS / TypeScript
    ├── product-service/                # Microservicio Spring Boot / Java
    └── order-service/                  # Microservicio FastAPI / Python
```

---

## 🚀 Requisitos e Instalación

### Requisitos del Sistema
- Python 3.10 o superior (compatible y probado en Python 3.14).
- Git instalado (para instalación directa desde GitHub).
- Paquetes requeridos (instalados automáticamente con `pip`): `Flask`, `joblib`, `matplotlib`, `numpy`, `pandas`, `scikit-learn`, `seaborn`.

---

### Guía Rápida para Windows (PowerShell / CMD)

En Windows: abra PowerShell en la raíz del proyecto, ejecute `python -m venv .venv`, active con `.venv\Scripts\Activate.ps1`, instale con `pip install -e .` y corra `python vulnminer.py scan .`.

### Guía Rápida para Linux (Ubuntu / Debian / Fedora / Arch)

#### Opción A: Instalación global en 1 paso con `pipx` (recomendada, sin clonar el repo)
En distribuciones Linux modernas (Ubuntu 23.04+, Debian 12+, etc.), `pipx` evita conflictos con el Python del sistema (`externally-managed-environment`):
```bash
# Ubuntu / Debian:
sudo apt update && sudo apt install -y python3 python3-pip python3-venv pipx git
# (En Fedora: sudo dnf install -y python3 python3-pip pipx git)
# (En Arch: sudo pacman -S python python-pipx git)

pipx ensurepath
# Recarga tu shell (o cierra y abre la terminal):
source ~/.bashrc

pipx install "git+https://github.com/StevenDev77/Laboratorio1_Modelo_Mineria_Datos.git"
```

#### Opción B: Instalación con entorno virtual (`venv`)
```bash
python3 -m venv ~/vulnminer-env
source ~/vulnminer-env/bin/activate
pip install "git+https://github.com/StevenDev77/Laboratorio1_Modelo_Mineria_Datos.git"
```

#### Opción C: Si ya clonaste el repositorio en Linux
```bash
git clone https://github.com/StevenDev77/Laboratorio1_Modelo_Mineria_Datos.git
cd Laboratorio1_Modelo_Mineria_Datos
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

#### Ejecutar el análisis en cualquier proyecto de microservicios (Linux)
```bash
cd /ruta/a/tu-proyecto-microservicios
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```
*(Los reportes se generan en `./reportes/analisis.json` y `./reportes/analisis.html` dentro de tu proyecto).*

---

### Estructuras de Microservicios Soportadas
`vulnminer` descubre automáticamente servicios heterogéneos dentro de la carpeta analizada (en nivel 1 o agrupados en subcarpetas como `services/` o `apps/`):
- **API Gateway:** Node/Express, Fastify, `nginx.conf`, `gateway.js`, `Dockerfile`.
- **NestJS (`user-service`):** `package.json` (`@nestjs/core`), `nest-cli.json`, `src/app.module.ts`, `src/main.ts`.
- **Spring Boot (`product-service`):** `pom.xml`, `build.gradle`, `build.gradle.kts`, `src/main/java/`, `application.yml`/`application.properties` (en raíz o `src/main/resources/`).
- **FastAPI / Python (`order-service`):** `requirements.txt`, `pyproject.toml`, `Pipfile`, `app/main.py`, `src/main.py`.
- **Configuración e Infraestructura:** `docker-compose.yml`, `Dockerfile`, `openapi.*` / `swagger.*` *(carpetas y archivos sensibles como `.env`, `keys`, `node_modules`, `dist` y `.git` se excluyen automáticamente)*.

---

## 🔬 Reproducción del Pipeline SEMMA

Para regenerar los datos, gráficos, entrenamiento y evaluación desde cero:

```bash
# Fase 1: Sample (Muestreo y partición 70/15/15)
python -m src.semma.sample

# Fase 2: Explore (Análisis exploratorio y gráficos estadísticos)
python -m src.semma.explore

# Fase 3: Modify (Extracción de características y pipeline TF-IDF)
python -m src.semma.modify

# Fase 4: Model (Entrenamiento y comparación de algoritmos)
python -m src.semma.model

# Fase 5: Assess (Evaluación sobre conjunto de prueba independiente)
python -m src.semma.assess
```

O ejecute todo en una sola línea:
```bash
python -m src.semma.run_pipeline
```

---

## 💻 Uso de la Herramienta (CLI & Interfaz Web)

### 1. Interfaz Gráfica Web Interactiva (Dashboard)
Para iniciar la interfaz gráfica web en su navegador:
```bash
python vulnminer.py ui
```
O especificando puerto:
```bash
python vulnminer.py ui --port 5000
```
La interfaz web proporciona:
- **Tablero de Auditoría en Vivo:** Selección de ruta, ejecución interactiva del escáner, visualización de microservicios descubiertos y filtros avanzados de hallazgos por severidad, servicio y CWE.
- **Visualizador SEMMA:** Tablas comparativas de algoritmos (Random Forest, SVM, Regresión Logística) y galería de figuras estadísticas.
- **Explorador de Dataset y Mapeos:** Tabla con búsqueda de las 529 muestras y matriz de relaciones CWE <-> OWASP 2025/2023.

---

### 2. Ejecución mediante Línea de Comandos (CLI)

### Sintaxis General
```bash
vulnminer scan [RUTA_PROYECTO] [OPCIONES]
```

### Opciones de `vulnminer scan`

| Opción | Valor por defecto | Descripción |
| :--- | :--- | :--- |
| `path` | `.` | Ruta del directorio raíz del proyecto a analizar. |
| `--standards` | `owasp2025,api2023` | Estándares a evaluar (`owasp2025`, `api2023` o ambos separados por coma). |
| `--format` | `json,html` | Formatos de reporte a generar (`json`, `html` o `json,html`). |
| `--output` | `./reportes` | Carpeta de destino para `analisis.json` y `analisis.html`. |
| `--fail-on` | `Alta` | Severidad mínima bloqueante (`Critica`/`Crítica`, `Alta`, `Media`, `Baja`). Bloquea hallazgos con severidad `>=` al umbral. |
| `--no-fail` | Desactivado | Modo informativo: reporta todos los hallazgos pero devuelve siempre código `0` (salvo errores de ejecución). |
| `--min-confidence <float>` | `0.60` | Confianza mínima del modelo (rango `0.0` a `1.0`) para reportar un hallazgo. Valores fuera de rango o no numéricos devuelven código `2`. |
| `--diff-base <ref>` | `None` | Compara `<ref>...HEAD` (triple punto: desde el merge-base) e incluye solo archivos añadidos, copiados, modificados o renombrados en ese delta. Descubre la estructura del proyecto para asignar contexto, pero no clasifica los archivos sin cambios. En los archivos cambiados analiza su contenido actual completo, no solo las líneas añadidas. |
| `--changed-files <archivo.txt>` | `None` | Alternativa incremental: lee una lista de rutas modificadas (una por línea). |
| `--commit <sha>` | `git rev-parse HEAD` | SHA del commit evaluado. Si se omite, intenta resolver `HEAD` automáticamente o deja `null`. |
| `--branch-source <nombre>` | `None` | Nombre de la rama origen del Pull Request (ej. `feature/login`). |
| `--branch-target <nombre>` | `None` | Nombre de la rama destino del Pull Request (ej. `dev`). |
| `--pr-number <n>` | `None` | Número identificador del Pull Request. |
| `--include-snippets` | Desactivado | Incluye el fragmento de código fuente (`evidence`) en JSON y HTML. Apagado por defecto para no exponer código ni secretos en artefactos CI o notificaciones. |
| `--verbose` | Desactivado | Muestra el stack trace completo en `stderr` ante errores internos. |

### Códigos de Salida

| Código | `overall_result` | Significado |
| :---: | :---: | :--- |
| `0` | `PASS` | Análisis completado sin hallazgos bloqueantes según la política activa (o ejecutado con `--no-fail`, o diff sin archivos analizables). |
| `1` | `FAIL` | Análisis completado con al menos un hallazgo cuya severidad es `>=` al umbral de `--fail-on`. |
| `2` | `ERROR` | El análisis no pudo completarse (ruta inexistente, `--standards` inválido, modelo ausente, referencia git inválida o excepción no controlada). Se escribe igualmente `analisis.json` con `"overall_result": "ERROR"` y el detalle en `"error"`. |

*(Los mensajes de error y trazas van a `stderr`; el resumen y la línea final `RESULTADO: PASS|FAIL|ERROR (código N)` se emiten en `stdout`).*

### Ejemplo de Uso en CI / GitHub Actions (Pull Requests)
```bash
vulnminer scan . --diff-base origin/dev --commit $SHA --fail-on Alta --format json --output ./reportes
```

Con metadatos completos del Pull Request:
```bash
vulnminer scan . \
  --diff-base origin/dev \
  --commit "$GITHUB_SHA" \
  --branch-source "$GITHUB_HEAD_REF" \
  --branch-target "$GITHUB_BASE_REF" \
  --pr-number "$PR_NUMBER" \
  --fail-on Alta \
  --min-confidence 0.60 \
  --format json,html \
  --output ./reportes
```

### Ejemplo de Escaneo Local sobre el Proyecto de Prueba
```bash
python vulnminer.py scan test_microservices --standards owasp2025,api2023 --format json,html --output ./reportes
```

En sistemas Windows también está disponible `vulnminer.bat`:
```cmd
vulnminer.bat scan test_microservices --output ./reportes
```

---

## 📄 Contrato del Reporte JSON (`analisis.json`)

El pipeline CI/CD consume `analisis.json` con el siguiente esquema garantizado:

```json
{
  "tool": "vulnminer",
  "version": "1.0.0",
  "commit": "a8c42f1...",
  "branch_source": "feature/login",
  "branch_target": "dev",
  "pr_number": 25,
  "overall_result": "PASS | FAIL | ERROR",
  "exit_code": 0,
  "fail_on": "Alta",
  "min_confidence": 0.6,
  "project_name": "mi-proyecto",
  "microservices": ["auth-service"],
  "files_analyzed_count": 3,
  "findings_count": 2,
  "blocking_findings_count": 1,
  "findings": [
    {
      "microservice": "auth-service",
      "file": "src/controllers/user.ts",
      "line": 42,
      "category": "A01:2025 Broken Access Control",
      "owasp_top10": "A01:2025",
      "owasp_api": "API1:2023",
      "severity": "Alta",
      "confidence": 0.82,
      "description": "Autorización insuficiente a nivel de objeto (BOLA/IDOR)",
      "recommendation": "Verificar en cada endpoint que el identificador del recurso solicitado pertenezca al usuario autenticado antes de leer o modificar datos.",
      "blocking": true
    }
  ],
  "error": null
}
```

- `file` siempre es ruta relativa a la raíz del proyecto analizado con separador `/`.
- Si un archivo no pertenece a ningún microservicio detectado, `microservice` toma el valor `"(raíz)"`.
- Por seguridad, no se incluyen fragmentos de código ni secretos salvo que se indique explícitamente `--include-snippets`.

---

## 🧪 Ejecución de Pruebas Automatizadas

```bash
pip install -e ".[dev]"
pytest
```

---

## 📊 Reportes Generados
Al finalizar el análisis, VulnMiner genera:
1. **Salida resumida en consola (`stdout`):** Microservicio, archivo, línea, categoría OWASP, confianza, severidad, carácter bloqueante y línea final `RESULTADO: PASS|FAIL|ERROR (código N)`.
2. **`reportes/analisis.json`:** Estructura de datos completa conforme al contrato de integración CI/CD.
3. **`reportes/analisis.html`:** Tablero ejecutivo con el estado global (`PASS`/`FAIL`/`ERROR`), métricas por severidad y hallazgos clasificados.

## Validación y Limitaciones

- El dataset distribuido contiene casos controlados documentados en `data/raw/sources_manifest.csv`; las fuentes públicas se usan como referencia, no como afirmación de extracción literal.
- `group_id` y `content_hash` evitan que variantes equivalentes crucen train, validación y test.
- El catálogo de las 20 categorías OWASP se encuentra en `data/reference/owasp_catalog.json`. Las categorías sin evidencia o mecanismo estático suficiente están declaradas como `not_evaluated`.
- Para la demostración externa exigida por la guía, ejecute `python -m src.semma.external_assess <ruta-repositorio-docente>`. El repositorio no debe haber contribuido al entrenamiento.
