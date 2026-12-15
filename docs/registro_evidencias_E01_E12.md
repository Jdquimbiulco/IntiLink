# Registro de Evidencias de Validación del Pipeline DevSecOps (`E01`–`E12`)

Este documento consolida la trazabilidad de las ejecuciones reales en **GitHub Actions** y **Telegram** correspondientes a la **Tabla 3 (Sección 4.6)** y a la participación individual en ramas `feature/*` (**Sección 7.4**) del Proyecto Integrador del Segundo Parcial.

---

## 1. Trazabilidad de Participación por Integrante (`feature/* -> dev`)

| Integrante (GitHub) | Rama `feature/*` creada desde `dev` | Pull Request (`#` y enlace) | Estado de Checks (`branch-guard`, `security-scan`, `build-and-test`) |
| :--- | :--- | :--- | :--- |
| `@Jdquimbiulco` | `feature/plantilla-evidencias` | Pendiente de registrar URL del PR | Pendiente |
| `@StevenDev77` | `feature/...` | Pendiente de registrar URL del PR | Pendiente |
| `@Pa004` | `feature/...` | Pendiente de registrar URL del PR | Pendiente |

---

## 2. Matriz de Evidencias Empíricas (`E01` a `E12`)

| ID | Escenario obligatorio | Ramas (`origen -> destino`) | Resultado esperado | Enlace al PR / Run de GitHub Actions | Artefacto / Evidencia Telegram |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **E01** | PR limpio sin vulnerabilidades | `feature/* -> dev` | Checks en verde y merge habilitado | Pendiente | `vulnminer-report` (`PASS`, código `0`) |
| **E02** | PR con vulnerabilidades bloqueantes | `feature/* -> dev` | Merge bloqueado + alerta en Telegram | Pendiente | `vulnminer-report` (`FAIL`, código `1`) + captura Telegram |
| **E03** | Promoción inválida directa a `test` | `feature/* -> test` | Bloqueado por `branch-guard` | Pendiente | Log de rechazo en `branch-guard` |
| **E04** | Promoción inválida directa a `main` | `feature/* -> main` | Bloqueado por `branch-guard` | Pendiente | Log de rechazo en `branch-guard` |
| **E05** | Promoción inválida saltando `test` | `dev -> main` | Bloqueado por `branch-guard` | Pendiente | Log de rechazo en `branch-guard` |
| **E06** | Promoción válida hacia entorno de pruebas | `dev -> test` | Controles y suite QA/API/RBAC aprobados | Pendiente | Run en verde (`unit` + `integration` + `QA`) |
| **E07** | Liberación final hacia producción | `test -> main` | Todos los controles + manifiesto final aprobados | Pendiente | Step Summary de liberación + tag `v1.0.0` |
| **E08** | Fallo de ejecución del modelo (`código 2`) | `* -> dev` | Bloqueo preventivo (fail-closed) | Pendiente | Log código `2` + alerta Telegram de error |
| **E09** | Fallo en pruebas automatizadas | `feature/* -> dev` | `build-and-test` falla y bloquea el merge | Pendiente | Log del test fallido + PR bloqueado |
| **E10** | Corrección de vulnerabilidad en el mismo PR | `feature/* -> dev` | Re-ejecución automática (`synchronize`) y aprobación | Pendiente | Historial del mismo PR pasando de rojo a verde |
| **E11** | Intento de `git push` directo a rama protegida | Push directo a `dev`/`test`/`main` | Rechazado por GitHub Ruleset (`GH013`) | Pendiente | Captura de consola con rechazo `GH013` |
| **E12** | Fallo en el envío a Telegram | `feature/* -> dev` | Error registrado en logs sin desbloquear el merge | Pendiente | Log `[REDACTED]` en `notify-telegram` + PR bloqueado |
