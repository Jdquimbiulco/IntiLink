# Registro de Incidente — Exposición Histórica de Credenciales y Claves

**Fecha del registro:** 2026-12-05  
**Repositorio:** `IntiLink` (visibilidad remota: pública)  
**Estado:** Mitigado en código/configuración de la rama `chore/devsecops-pipeline` (pendiente rotación manual en entornos locales/externos)

---

## 1. Qué se expuso y línea de tiempo

Durante la auditoría de higiene del historial Git se identificaron dos artefactos sensibles versionados en etapas tempranas del proyecto:

1. **Archivos `.env` con `SERVICE_TOKEN` personalizado:**
   - **Rutas:** `auth-service/.env` y `stego-service/.env`.
   - **Desde:** `2026-10-31` (commits `37a8389` y `9f25847`).
   - **Alcance:** ambos archivos compartían el mismo valor en `SERVICE_TOKEN` (prefijo SHA-256: `2c8bd785`), distinto del marcador incluido en `.env.example` (prefijo SHA-256: `bf4aba7a`). Ninguna otra variable difería de los valores de ejemplo de desarrollo local.
2. **Clave privada RSA de firma JWT (`private.pem`) y su clave pública asociada:**
   - **Ruta privada:** `auth-service/keys/private.pem` (prefijo SHA-256: `774be7c9`).
   - **Ventana en historial:** incorporada el `2026-10-31` (`37a8389` y `9f25847`), presente en 11 commits (incluido el tag `v1.0.0` en `4a6ba76`) y eliminada el `2026-11-05` (`018926f` y `8f53c0e`).
   - **Persistencia de la pareja pública:** las copias `auth-service/keys/public.pem` y `stego-service/keys/public.pem` (prefijo SHA-256: `ea737243`), correspondientes matemáticamente a esa clave privada histórica, permanecían versionadas en `HEAD` aunque el arranque en Docker ya generaba llaves nuevas en `/run/keys`.

---

## 2. Por qué NO se reescribió el historial de Git

1. **Exposición pública previa no revocable:** al tratarse de un repositorio público en GitHub desde octubre/noviembre de 2026, cualquier commit empujado debe asumirse potencialmente copiado por clones, *forks* o indexadores automáticos; `git filter-repo` y `push --force` no revocan el conocimiento externo de esos bytes.
2. **Impacto operativo en el equipo y trazabilidad:** reescribir la historia invalidaría los clones locales de los colaboradores y alteraría las referencias de entregas previas (`v1.0.0`) sin aportar seguridad criptográfica real frente a la rotación e invalidación efectiva de las credenciales.

---

## 3. Acciones ejecutadas en el repositorio

- **Retiro de `.env` del índice (`a76ac09`):** eliminación con `git rm --cached` de `auth-service/.env` y `stego-service/.env`, manteniendo únicamente `.env.example`.
- **Retiro de claves públicas ligadas al par comprometido (`d225885`):** eliminación con `git rm` de `auth-service/keys/public.pem` y `stego-service/keys/public.pem`, dejando `.gitkeep` vacío.
- **Bloqueo preventivo en Git y Docker (`d225885`, `f568fa1`):** reglas `**/.env`, `**/keys/*.pem` y `**/keys/*.key` en `.gitignore` y exclusiones equivalentes en `auth-service/.dockerignore` y `stego-service/.dockerignore`.
- **Generación efímera aislada:** `auth-service/docker-entrypoint.sh` crea automáticamente un par RSA 2048 nuevo (`umask 077`) y certificados TLS internos en el volumen privado `jwt_keys` (`/run/keys`), nunca en el árbol del repositorio.

---

## 4. Acciones manuales pendientes de rotación

Cada integrante del equipo y responsable de despliegue debe completar:

1. **Rotar `SERVICE_TOKEN` local y en cualquier entorno desplegado:** reemplazar en `auth-service/.env` y `stego-service/.env` cualquier valor cuyo hash inicie con `2c8bd785` por un secreto nuevo generado con `openssl rand -hex 32`.
2. **Purgar volúmenes de llaves antiguos:** si algún entorno conserva un volumen Docker `jwt_keys` creado antes del `2026-11-05` o poblado manualmente con el par antiguo, recrearlo ejecutando `docker compose down -v` (o `docker volume rm intilink_jwt_keys`) antes de volver a iniciar los servicios.
