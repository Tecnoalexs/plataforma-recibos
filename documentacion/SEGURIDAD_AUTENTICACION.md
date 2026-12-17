# Autenticación y seguridad (módulo 1, ampliación)

Este documento cubre lo que se agregó al módulo de acceso: Argon2id, verificación en dos pasos con aplicación
autenticadora, códigos de recuperación, ingreso con número de documento, verificación del correo, límite por IP,
roles y permisos, operador de plataforma, una API JSON protegida y la preparación para passkeys.

Se mantuvo la arquitectura existente (Starlette + psycopg con SQL directo + Row-Level Security). No se migró a
FastAPI ni SQLAlchemy porque la protección entre empresas se apoya en RLS de PostgreSQL, que ya funciona y está probada.
Nada de lo anterior se eliminó: el código por correo sigue disponible para quien todavía no tiene autenticador.

## Qué cambió, etapa por etapa

| Etapa | Qué se hizo | Archivos |
|---|---|---|
| 1. Contraseñas | Argon2id (t=3, 64 MiB, p=4). Las claves scrypt anteriores siguen sirviendo y se recifran solas en el siguiente ingreso. | `acceso/claves.py` |
| 2. Base de datos | Migración `002_seguridad.sql`: roles nuevos, permisos, documento, TOTP, códigos de recuperación, verificación de correo, intentos por IP, credenciales WebAuthn y funciones de plataforma. La 001 no se tocó. | `migraciones/002_seguridad.sql` |
| 3. Dos pasos | TOTP (RFC 6238) compatible con Google y Microsoft Authenticator, QR sin JavaScript, 10 códigos de recuperación de un solo uso y anti-repetición. Obligatorio para Superadministrador, Administrador y Operador. | `acceso/totp.py`, `acceso/dos_pasos.py` |
| 4. Identidad | Ingreso con correo **o** número de documento; el correo es opcional para trabajadores. Verificación del correo por enlace. Límite de intentos por IP. | `acceso/servicio.py`, `acceso/verificacion.py` |
| 5. Permisos | Catálogo de permisos por rol, Superadministrador por empresa, operador de plataforma que no ve datos de las empresas, API `/api/v1/…` con CSRF por cabecera. | `acceso/permisos.py`, `acceso/plataforma.py`, `acceso/api.py` |
| 6. Passkeys | Tabla, configuración y funciones de guardado listas; falta conectar la biblioteca y el JavaScript del navegador. | `acceso/llaves.py` |

## Roles y permisos

| Rol | Dónde | Permisos | Dos pasos |
|---|---|---|---|
| Superadministrador | cada empresa | usuarios.ver, usuarios.gestionar, usuarios.roles_admin, bitacora.ver | obligatorio |
| Administrador | cada empresa | usuarios.ver, usuarios.gestionar, bitacora.ver | obligatorio |
| Analista de nómina | cada empresa | nomina.gestionar | opcional |
| Firmante autorizado | cada empresa | recibos.firmar | opcional |
| Trabajador | cada empresa | recibos.propios | opcional |
| Operador | solo la empresa «Plataforma» | plataforma.empresas | obligatorio |

- Solo un Superadministrador asigna o quita los roles Superadministrador y Administrador, o modifica a otro administrador.
- La empresa siempre conserva al menos un Superadministrador activo.
- El operador crea, suspende y reactiva empresas mediante funciones de PostgreSQL que verifican su sesión dentro
  de la base. No puede leer usuarios, recibos ni bitácoras de ninguna empresa: RLS se lo impide.
- Suspender una empresa cierra al instante todas sus sesiones.

## Cómo se guarda cada secreto

| Dato | Cómo se guarda |
|---|---|
| Contraseña | Argon2id con sal propia |
| Secreto del autenticador | AES-256-GCM con `CLAVE_CIFRADO`; el id del usuario va como dato asociado, así que copiarlo a otra cuenta no sirve |
| Códigos de recuperación | HMAC-SHA256 con `CLAVE_SECRETA` |
| Código por correo, enlaces de recuperación y de verificación, token de sesión | resumen (HMAC o SHA-256); nunca el valor |
| Contraseña temporal | solo se muestra una vez al administrador o se envía por correo; en la base, Argon2id |

## Reglas de ingreso

1. El usuario escribe su correo o su número de documento (mayúsculas, guiones y puntos se ignoran: `v-12.345.678` es `V12345678`).
2. Límites: 5 fallos bloquean la cuenta 15 minutos; 30 fallos desde una misma IP en 15 minutos bloquean esa IP para todas las cuentas.
3. Segundo paso:
   - autenticador activado → código de la aplicación (o un código de recuperación);
   - sin autenticador y con correo → código de 6 dígitos por correo (al usarlo, el correo queda verificado);
   - trabajador sin correo ni autenticador → sin segundo paso (queda registrado como `segundo_factor: ninguno`).
4. Si el rol exige dos pasos y la cuenta aún no los tiene, el portal solo deja abrir `/cuenta/2fa`, cambiar la contraseña y salir.
5. El código del autenticador no se puede usar dos veces, ni siquiera en otro navegador.

## Riesgos que quedan y cómo cubrirlos

- **Trabajador sin correo ni autenticador:** solo tiene contraseña. Recomendación: pedir que active el autenticador
  (aparece la invitación en Inicio) o hacerlo obligatorio para trabajadores cuando el módulo de recibos esté listo.
- **El documento es único en toda la plataforma:** una persona tiene una sola cuenta aunque trabaje en dos empresas.
  Si eso hace falta, hay que pedir la empresa (RIF) en la pantalla de ingreso.
- **`CLAVE_CIFRADO`:** si se pierde, los autenticadores dejan de funcionar y hay que restablecerlos. Guárdala fuera de
  la base (gestor de secretos) y con respaldo.

---

# Probar cada funcionalidad en tu computadora

## Preparación (una sola vez)

```bash
docker compose up -d                       # PostgreSQL 16
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt            # incluye argon2-cffi y segno
cp .env.ejemplo .env                       # cambia CLAVE_SECRETA y genera CLAVE_CIFRADO
python -m portal.herramientas.migrar       # aplica 001 y 002
python -m portal.herramientas.demo         # empresas, usuarios, trabajador y operador de prueba
uvicorn portal.principal:aplicacion --reload
```

Contraseña de todos los usuarios de prueba: `Demo2026segura`. Los correos se ven en <http://localhost:8000/demo/correos>.
Necesitas Google Authenticator o Microsoft Authenticator en tu teléfono.

> ¿Ya tenías una base con la migración 001? Basta con `python -m portal.herramientas.migrar`: aplica solo la 002
> y convierte a los administradores existentes en Superadministradores.

## 1. Ingreso con correo y contraseña + Argon2id

1. Entra con `nomina@losandes.demo`. Copia el código de 6 dígitos que aparece en pantalla (modo demo).
2. Comprueba el formato guardado:
   ```bash
   psql "$BD_URL_ADMIN" -c "SELECT correo, left(clave_cifrada, 30) FROM usuario"
   ```
   Todas empiezan con `$argon2id$v=19$m=65536,t=3,p=4$`.

## 2. Dos pasos obligatorios para administradores

1. Entra con `admin@losandes.demo`. Después del código por correo, el portal te lleva a **Verificación en dos pasos**
   y no te deja abrir Usuarios ni Inicio (prueba abrir `/admin/usuarios`: vuelve a `/cuenta/2fa`).
2. Pulsa **Configurar mi autenticador**, escanea el QR y escribe el código.
3. Aparecen 10 códigos de recuperación. Guárdalos y pulsa **Ya los guardé**.
4. Cierra sesión y vuelve a entrar: ahora no llega correo, pide el código de la aplicación.
5. Comprueba que el secreto está cifrado:
   ```bash
   psql "$BD_URL_ADMIN" -c "SELECT correo, left(totp_secreto, 20) FROM usuario WHERE totp_secreto IS NOT NULL"
   ```
   Verás `v1$…`, no la clave que mostraba la pantalla.

## 3. Códigos de recuperación de un solo uso

1. Cierra sesión. Entra con el admin y, en lugar del código de la aplicación, escribe uno de los códigos de recuperación.
2. Entras, y en `/demo/correos` aparece el aviso «usaste un código de recuperación, te quedan 9».
3. Repite con el **mismo** código: «Código incorrecto».
4. En **Mi cuenta → Verificación en dos pasos → Generar códigos nuevos** los anteriores dejan de servir.
5. Un administrador no puede desactivar su autenticador: el botón no aparece y el servidor lo rechaza.

## 4. Dos pasos opcionales para trabajadores y analistas

1. Entra con `nomina@losandes.demo`. En Inicio aparece **Protege tu cuenta**.
2. Actívalo como en el punto 2. Desde la misma pantalla puedes desactivarlo con tu contraseña y un código.

## 5. Ingreso de trabajadores con número de documento

1. Entra con `V12345678` (o `v-12.345.678`) y `Demo2026segura`: entra directo, porque no tiene correo.
2. Como `admin@losandes.demo`, en **Usuarios → Agregar usuario** crea un trabajador: tipo Cédula, documento
   `V87654321`, sin correo, rol Trabajador. El aviso muestra su contraseña temporal para entregársela.
3. Entra con ese documento y la temporal: obliga a cambiarla.
4. Intenta crear otro usuario con el mismo documento: «Ese número de documento ya tiene una cuenta en la plataforma».
5. Intenta crear un Analista sin correo: el correo es obligatorio para el personal.

## 6. Recuperación segura de la contraseña

1. En **Olvidé mi contraseña** escribe `admin@losandes.demo` (o un documento). La respuesta es siempre la misma,
   exista o no la cuenta.
2. En `/demo/correos` abre el enlace, crea la contraseña nueva. Al entrar te sigue pidiendo el autenticador:
   recuperar la contraseña **no** quita los dos pasos.
3. Pídelo para `V12345678`: no se envía nada, porque no tiene correo (debe pedirle una temporal al administrador:
   botón **Clave temporal** en Usuarios).
4. Límites: 3 enlaces por cuenta por hora y 10 pedidos por IP por hora.

## 7. Verificación del correo

1. Como admin crea un analista con correo. En la base, `correo_verificado_en` está vacío.
2. Entra con ese analista: al usar el código del correo, el correo queda verificado.
3. Alternativa: en **Mi cuenta → Enviarme el enlace de verificación** y abre el enlace de `/demo/correos`.
   Ábrelo dos veces: la segunda dice que el enlace ya no sirve.
4. Mientras el correo no esté verificado, «Olvidé mi contraseña» no envía enlaces a esa cuenta.

## 8. Sesiones y cierre de sesión

1. Entra con el mismo usuario en dos navegadores. En **Mi cuenta → Sesiones abiertas** aparecen ambas.
2. **Cerrar las demás** cierra la del otro navegador al instante.
3. **Cerrar sesión** invalida la cookie en el servidor (aunque alguien la hubiera copiado).
4. Revisa la cookie en las herramientas del navegador: `HttpOnly`, `SameSite=Lax` (`Strict` la de CSRF) y,
   con `ENTORNO=produccion`, `Secure`.
5. Se cierra sola tras 60 minutos sin actividad o 8 horas en total.

## 9. Protección contra intentos repetidos

1. Escribe mal la clave de `rrhh@losandes.demo` 5 veces: la cuenta queda bloqueada 15 minutos y llega un aviso.
   El admin puede **Desbloquear**.
2. Límite por IP: arranca con `MAX_INTENTOS_IP=3` y falla 3 veces con correos distintos. El cuarto intento,
   aunque sea correcto, responde «Hubo demasiados intentos desde esta conexión».

## 10. Roles, permisos y Superadministrador

1. Crea con `admin@losandes.demo` (Superadministrador) un usuario con rol Administrador; entra con él.
2. Ese administrador no puede marcar Superadministrador ni Administrador en otros usuarios, ni desactivar al Superadministrador.
3. Un analista que abre `/admin/usuarios` recibe «No tienes permiso».
4. Intenta quitarte el rol de Superadministrador siendo el único: «La empresa debe tener al menos un Superadministrador activo».
5. Si alguien pierde el teléfono: botón **Restablecer 2FA** en Usuarios; en su próximo ingreso configura un autenticador nuevo.

## 11. Separación entre empresas

1. Entra con `admin@elavila.demo` en otro navegador: solo ve su empresa.
2. Cambia en la URL el id de un usuario de Los Andes (p. ej. `/admin/usuarios/<id>/desactivar`): «Usuario no encontrado».
3. Directo contra la base, con el rol de la aplicación:
   ```bash
   psql "$BD_URL" -c "SELECT count(*) FROM usuario"                       # 0: sin empresa no ve nada
   psql "$BD_URL" -c "SELECT set_config('app.empresa_id','<id empresa>',false); SELECT nombre FROM usuario"
   ```

## 12. Operador de la plataforma

1. Entra con `operador@recibove.demo`; activa su autenticador (obligatorio).
2. En **Empresas** registra una empresa nueva. Su Superadministrador recibe la contraseña temporal en `/demo/correos`.
3. **Suspender** una empresa cierra sus sesiones: el admin que estaba dentro vuelve a la pantalla de ingreso.
4. El operador no puede abrir `/admin/usuarios` ni `/api/v1/usuarios`, ni ve nombres de usuarios de ninguna empresa.
5. Para crear el operador en una instalación real:
   ```bash
   python -m portal.herramientas.crear_operador --nombre "Tu Nombre" --correo tu@correo.com
   ```

## 13. API JSON protegida

Con una sesión abierta en el navegador (copia la cookie `sesion` desde las herramientas del navegador):

```bash
curl -s -b "sesion=…" http://localhost:8000/api/v1/yo            # usuario, empresa, roles, permisos y csrf
curl -s -b "sesion=…" http://localhost:8000/api/v1/usuarios      # 403 si no tienes usuarios.ver
curl -s -X POST -b "sesion=…" http://localhost:8000/api/v1/salir # 403: falta X-CSRF-Token
curl -s -X POST -b "sesion=…; csrf=<csrf>" -H "X-CSRF-Token: <csrf>" -H "Origin: http://localhost:8000" \
     http://localhost:8000/api/v1/salir                         # 200: sesión cerrada
```

Sin sesión todas responden 401. Un admin que aún no activó los dos pasos recibe 403 `activar_2fa`.

## 14. Bitácora de eventos

En **Actividad de acceso** (o la tabla `evento_acceso`) quedan, con IP y navegador: ingreso exitoso (con
`segundo_factor`: correo, totp, recuperacion o ninguno), contraseña incorrecta, bloqueo, IP limitada, cierre de sesión,
2FA activado, desactivado, restablecido, códigos regenerados y usados, correo verificado, contraseña temporal asignada,
cambio de roles y empresas creadas o suspendidas por el operador.

## 15. Pruebas automáticas

```bash
pytest portal/pruebas -q     # 66 pruebas, base nueva en cada ejecución
pytest pruebas -q            # 26 pruebas del prototipo SQLite (sin cambios)
```

Las nuevas están en `prueba_dos_pasos.py` (TOTP, QR, anti-repetición, códigos de recuperación, obligatoriedad, restablecer)
y `prueba_seguridad.py` (documento, correo opcional, verificación de correo, recuperación, límite por IP, roles,
último Superadministrador, operador, RLS en tablas nuevas, API y recifrado de scrypt).

## Próximo paso: passkeys

`acceso/llaves.py` explica los tres pasos pendientes: instalar `webauthn` (py_webauthn), agregar un archivo JS propio
que llame a `navigator.credentials.create()` / `get()`, y las dos rutas de registro e ingreso. La tabla
`credencial_webauthn` y `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_NOMBRE` ya existen.
