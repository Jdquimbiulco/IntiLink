# Registro de Evidencias del Pipeline DevSecOps (`E01`–`E12`)

Trazabilidad de las ejecuciones reales en **GitHub Actions** y **Telegram** correspondientes a la **Tabla 3 (Sección 4.6)** y a la participación individual en ramas `feature/*` (**Sección 7.4**) del Proyecto Integrador del Segundo Parcial.

Repositorio: https://github.com/Jdquimbiulco/IntiLink · Versión liberada: `v2.0.0`

---

## 1. Matriz de evidencias

| ID | Escenario | Ramas | Resultado obtenido | Pull Request |
| :---: | :--- | :--- | :--- | :--- |
| **E01** | PR limpio sin vulnerabilidades | `feature/plantilla-evidencias -> dev` | Los 3 checks en verde y merge habilitado | [#1](https://github.com/Jdquimbiulco/IntiLink/pull/1) |
| **E02** | PR con vulnerabilidades bloqueantes | `feature/prueba-vulnminer -> dev` | VulnMiner código `1` (4 hallazgos A05:2025 Injection, Crítica/Alta), merge bloqueado y alerta en Telegram | [#2](https://github.com/Jdquimbiulco/IntiLink/pull/2) (commit `0a19a05`) |
| **E03** | Promoción inválida a `test` | `feature/prueba-vulnminer -> test` | Bloqueado por `branch-guard` | [#3](https://github.com/Jdquimbiulco/IntiLink/pull/3) |
| **E04** | Promoción inválida a `main` | `feature/prueba-vulnminer -> main` | Bloqueado por `branch-guard` | [#4](https://github.com/Jdquimbiulco/IntiLink/pull/4) |
| **E05** | Saltar `test` | `dev -> main` | Bloqueado por `branch-guard` | [#5](https://github.com/Jdquimbiulco/IntiLink/pull/5) |
| **E06** | Promoción válida a pruebas | `dev -> test` | Unitarias, integración y suite funcional/API/RBAC en verde; fusionado | [#8](https://github.com/Jdquimbiulco/IntiLink/pull/8) |
| **E07** | Liberación a producción | `test -> main` | Todos los controles + validación final en verde; fusionado y etiquetado `v2.0.0` | [#9](https://github.com/Jdquimbiulco/IntiLink/pull/9) |
| **E08** | Error de ejecución del modelo | `feature/prueba-error-modelo-e08 -> dev` | VulnMiner código `2` (parámetro fuera de rango), bloqueo preventivo y alerta de error en Telegram | [#7](https://github.com/Jdquimbiulco/IntiLink/pull/7) |
| **E09** | Fallo de pruebas automatizadas | `feature/prueba-fallo-tests -> dev` | `build-and-test` en rojo por prueba unitaria fallida; merge bloqueado | [#6](https://github.com/Jdquimbiulco/IntiLink/pull/6) |
| **E10** | Corrección en el mismo PR | `feature/prueba-vulnminer -> dev` | Nuevo commit con consulta parametrizada; re-ejecución automática en verde y fusionado | [#2](https://github.com/Jdquimbiulco/IntiLink/pull/2) (commits `8131671`, `ae596d0`) |
| **E11** | `push` directo a rama protegida | push a `dev` | Rechazado: `GH013: Repository rule violations found for refs/heads/dev` | Evidencia de consola |
| **E12** | Falla el envío a Telegram | `feature/prueba-vulnminer -> dev` | Log `[WARN] Error HTTP 400 al contactar Telegram API`, sin exponer el token; el merge siguió bloqueado | Re-ejecución del run de [#2](https://github.com/Jdquimbiulco/IntiLink/pull/2) |

> Los artefactos `vulnminer-report` (JSON + HTML) de cada ejecución se descargan desde la pestaña **Actions** de cada PR (retención 30 días). Las ramas temporales de prueba se eliminaron tras capturar las evidencias; los PRs conservan el historial.

---

## 2. Participación por integrante (`feature/* -> dev`)

| Integrante | Rama `feature/*` | Pull Request | Estado |
| :--- | :--- | :--- | :--- |
| `@Jdquimbiulco` | `feature/plantilla-evidencias`, `feature/prueba-vulnminer`, `feature/readme-segundo-parcial` | [#1](https://github.com/Jdquimbiulco/IntiLink/pull/1), [#2](https://github.com/Jdquimbiulco/IntiLink/pull/2) | Fusionados |
| `@StevenDev77` | Pendiente | Pendiente | Pendiente |
| `@Pa004` | Pendiente | Pendiente | Pendiente |
