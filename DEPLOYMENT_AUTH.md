# Despliegue de OsintHunter

## Render

Crear un servicio Web desde el repositorio `YOONG1999/OsintHunter` y seleccionar la rama `feature/auth-manual-approval` para probar estos cambios.

- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers`
- Health check path: `/healthz`
- Configurar un Persistent Disk montado en `/var/data`. La base de investigaciones, cuentas, sesiones y ajustes se guardan allí. Sin disco persistente, los datos pueden perderse al reiniciar o redeplegar.

### Variables de entorno obligatorias

| Variable | Valor |
|---|---|
| `OSINT_DATA_DIR` | `/var/data` |
| `OSINT_ADMIN_EMAIL` | Correo que será la cuenta administradora |
| `OSINT_PUBLIC_URL` | URL HTTPS pública del servicio |

### Correo para verificación y recuperación

Configurar el proveedor SMTP:

- `OSINT_SMTP_HOST`
- `OSINT_SMTP_PORT` (587 para STARTTLS o 465 para SSL)
- `OSINT_SMTP_USER`
- `OSINT_SMTP_PASSWORD`
- `OSINT_SMTP_FROM`
- `OSINT_SMTP_SSL` = `1` únicamente para SSL en puerto 465; dejar sin definir para STARTTLS.

Sin SMTP, los correos de verificación y recuperación no se pueden entregar. Para pruebas locales únicamente se puede establecer `OSINT_AUTH_DEV_LINKS=1`, que devuelve el enlace de verificación/recuperación en la respuesta de la propia cuenta. No habilitarlo en producción.

### Inicio de sesión con Google (opcional)

Crear un OAuth Client ID de tipo Web en Google Cloud y registrar como Authorized redirect URI:

`https://TU-DOMINIO/api/auth/google/callback`

Configurar `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` y `GOOGLE_REDIRECT_URI` con esa URL exacta.

### Primer acceso de administración

1. Configurar `OSINT_ADMIN_EMAIL` en el entorno del servicio.
2. Abrir la aplicación y crear una cuenta usando exactamente ese correo.
3. Verificar ese correo desde el enlace recibido.
4. Iniciar sesión; la cuenta administradora queda habilitada y tendrá acceso a `/admin`.

Las cuentas normales quedan pendientes. El administrador debe exigir correo verificado, aprobar la cuenta y asignar un plan manualmente. No se asignan planes automáticamente.

## Prueba local en Windows

Desde la carpeta del repositorio:

```powershell
py -m pip install -r requirements.txt
$env:OSINT_ADMIN_EMAIL="tu-correo-administrador"
$env:OSINT_DATA_DIR="$PWD\data"
$env:OSINT_AUTH_DEV_LINKS="1"
py -m uvicorn app.main:app --host 127.0.0.1 --port 8787
```

Abrir `http://127.0.0.1:8787`. Para correo real, configurar SMTP y desactivar `OSINT_AUTH_DEV_LINKS`.

## Seguridad y alcance

- Las contraseñas se almacenan con PBKDF2-HMAC-SHA256 y salt individual.
- Las sesiones usan cookies HttpOnly, Secure bajo HTTPS y SameSite=Lax.
- Las operaciones de escritura usan token CSRF por sesión.
- Los casos y búsquedas globales se limitan al propietario; el administrador puede acceder a todos.
- Las cuentas pendientes, rechazadas o suspendidas no pueden usar la API de investigación.
- Los secretos OAuth y SMTP deben guardarse como variables privadas del proveedor, nunca en Git.
