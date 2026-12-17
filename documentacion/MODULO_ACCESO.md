# Módulo 1 · Acceso (usuarios y contraseñas)

Primer módulo del portal definitivo, hecho en **Python + PostgreSQL**. Se encarga de que solo entren las personas autorizadas y de que cada una vea únicamente lo de su empresa. Los módulos siguientes (trabajadores, nómina, firma, recibos) se apoyan en él.

El código está en `portal/`. El prototipo anterior, con SQLite, sigue en `app/` como referencia.

## Qué hace

| Función | Cómo funciona |
| --- | --- |
| Ingreso en dos pasos | Correo + contraseña y luego un código de 6 dígitos enviado al correo (vence en 5 minutos, 3 intentos) |
| Bloqueo por intentos | 5 contraseñas incorrectas seguidas bloquean la cuenta 15 minutos; el administrador puede desbloquearla |
| Mensajes que no revelan cuentas | El mismo mensaje y la misma demora si el correo no existe o si la clave es incorrecta |
| Sesiones en el servidor | La cookie solo lleva un token aleatorio; la sesión se cierra a los 60 minutos sin uso y siempre a las 8 horas; se puede cerrar desde el servidor |
| Cambio de contraseña | Pide la clave actual, aplica la política y cierra las demás sesiones |
| Olvidé mi contraseña | Enlace por correo de un solo uso (30 minutos, máximo 3 por hora); al usarlo desbloquea la cuenta y cierra todas las sesiones |
| Usuarios nuevos | El administrador los crea con una contraseña temporal que se debe cambiar en el primer ingreso |
| Roles | Administrador, analista de nómina y firmante autorizado; cada pantalla indica qué roles admite |
| Administración | Lista de usuarios, roles, desbloquear, activar y desactivar (desactivar cierra sus sesiones al instante) |
| Bitácora | Cada ingreso, fallo, bloqueo, cambio de clave y acción del administrador queda registrado |

## Política de contraseñas

- Al menos 10 caracteres y como máximo 128.
- Letras y números.
- Que no contenga el nombre ni el correo de la persona (se ignoran los acentos).
- Que no sea una clave común (`venezuela123`, `1234567890`…).

Se guardan cifradas con **scrypt** y una sal distinta por usuario. Nunca se guardan en claro.

## Cómo se protege cada dato

| Dato | En el navegador o el correo | En la base de datos |
| --- | --- | --- |
| Contraseña | La escribe la persona | `scrypt$…` (cifrado irreversible) |
| Código de 6 dígitos | En el correo | HMAC-SHA-256 con `CLAVE_SECRETA` |
| Token de sesión | Cookie `sesion` (HttpOnly, SameSite) | SHA-256 del token |
| Enlace de recuperación | En el correo | SHA-256 del token |

Si alguien copiara la base de datos, no podría entrar con nada de lo que encuentre ahí.

## Seguridad en PostgreSQL (Row-Level Security)

La aplicación se conecta con el rol **`portal_app`**, que no es dueño de las tablas. Por eso PostgreSQL le aplica las políticas de seguridad por fila:

1. Cada transacción declara su empresa: `SELECT set_config('app.empresa_id', '<uuid>', true)`. Lo hace `portal/nucleo/bd.py` al usar `conexion(empresa_id)`.
2. Las políticas `por_empresa` solo dejan leer y escribir filas de esa empresa.
3. Sin empresa declarada, `portal_app` no ve ningún usuario.
4. Antes de saber la empresa (al ingresar, al validar la cookie o un enlace de recuperación) se usan funciones `acceso_*` de tipo `SECURITY DEFINER`, que devuelven solo lo mínimo.
5. `portal_app` no puede borrar ni modificar la bitácora `evento_acceso`.

Aunque un error de programación olvidara filtrar por empresa, la base de datos seguiría impidiendo ver datos de otra.

## Tablas

| Tabla | Para qué |
| --- | --- |
| `empresa` | Empresas cliente (RIF, razón social, activa) |
| `rol` | Catálogo de roles |
| `usuario` | Personas con acceso; clave cifrada, intentos, bloqueo |
| `usuario_rol` | Qué roles tiene cada usuario |
| `sesion` | Sesiones abiertas y cerradas, con IP y navegador |
| `codigo_otp` | Códigos de 6 dígitos pendientes, usados o anulados |
| `restablecimiento_clave` | Enlaces de "olvidé mi contraseña" |
| `evento_acceso` | Bitácora de accesos |
| `correo_saliente` | Correos de demostración (en producción salen por SMTP) |
| `esquema_migraciones` | Qué migraciones ya se aplicaron |

Todo está en `portal/migraciones/001_acceso.sql`, con comentarios.

## Archivos

```
portal/
  principal.py              crea la aplicación (aplicacion)
  nucleo/
    configuracion.py        valores desde variables de entorno o el archivo .env
    bd.py                   conexion(empresa_id): abre la transacción y declara la empresa
    web.py                  plantillas, avisos, CSRF, cabeceras de seguridad
  acceso/
    claves.py               cifrar_clave, verificar_clave, errores_de_politica, clave_temporal
    fichas.py               tokens aleatorios y códigos OTP (solo se guarda su resumen)
    correo.py               envío por SMTP o a la bandeja de demostración
    servicio.py             toda la lógica: ingreso, sesiones, claves, recuperación, administración
    permisos.py             @requiere_sesion("admin", ...) para proteger pantallas
    rutas.py                las pantallas
  migraciones/001_acceso.sql
  herramientas/
    migrar.py               aplica las migraciones pendientes
    crear_empresa.py        registra una empresa y su primer administrador
    demo.py                 datos de demostración
  plantillas/               HTML de las pantallas
  pruebas/                  35 pruebas contra PostgreSQL real
```

## Ponerlo en marcha en tu computadora

**1. PostgreSQL 16.** La forma más simple es Docker:

```bash
docker compose up -d
```

Sin Docker, instala PostgreSQL 16 desde postgresql.org y crea el usuario y la base:

```sql
CREATE ROLE recibos_admin LOGIN CREATEDB PASSWORD 'cambiar-clave-admin';
CREATE DATABASE recibos OWNER recibos_admin;
```

**2. Python 3.12 o superior y dependencias:**

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

**3. Configuración:** copia `.env.ejemplo` como `.env` y cambia las claves.

**4. Crear las tablas y los datos de demostración:**

```bash
python -m portal.herramientas.migrar
python -m portal.herramientas.demo
```

**5. Arrancar:**

```bash
uvicorn portal.principal:aplicacion --reload
```

Abre <http://localhost:8000> y entra con `admin@losandes.demo` / `Demo2026segura`. En modo desarrollo el código de 6 dígitos aparece en pantalla, y todos los correos se ven en <http://localhost:8000/demo/correos>.

**Para una empresa real:**

```bash
python -m portal.herramientas.crear_empresa --rif J-12345678-9 --razon "Mi Empresa, C.A." --nombre "Ana Pérez" --correo ana@miempresa.com
```

## Pruebas

```bash
pytest portal/pruebas -q
```

Crean una base `recibos_prueba` nueva en cada ejecución (necesitan `PRUEBAS_BD_ADMIN` en el `.env`) y comprueban, entre otras cosas:

- ingreso completo y que el token de sesión no quede en la base;
- mismo mensaje con un correo inexistente y con una clave incorrecta;
- bloqueo a los 5 intentos, desbloqueo por el administrador y vencimiento del bloqueo;
- código incorrecto 3 veces, código vencido y que el código solo se guarde como resumen;
- cerrar sesión invalida la cookie aunque alguien la haya copiado; inactividad y límite de 8 horas;
- el cambio de clave cierra las otras sesiones; la clave temporal obliga a cambiarla;
- recuperación: misma respuesta exista o no el correo, enlace de un solo uso, vencido y máximo 3 por hora;
- un analista no entra a la administración; un administrador no puede tocar usuarios de otra empresa;
- directo contra PostgreSQL: el rol `portal_app` no ve, no modifica ni crea datos de otra empresa y no puede borrar la bitácora.

## Ampliación de seguridad (migración 002)

Argon2id, verificación en dos pasos con aplicación autenticadora y códigos de recuperación, ingreso con número de
documento, verificación del correo, límite por IP, Superadministrador, operador de plataforma, permisos por rol,
API JSON y preparación para passkeys: ver [SEGURIDAD_AUTENTICACION.md](SEGURIDAD_AUTENTICACION.md), que incluye
cómo probar cada función en tu computadora.

## Lo que sigue en este módulo (más adelante)

- Código OTP por WhatsApp, cuando el módulo de notificaciones esté listo.
- Conectar las passkeys (WebAuthn): la tabla y la configuración ya existen (`acceso/llaves.py`).
