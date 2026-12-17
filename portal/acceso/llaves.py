"""Passkeys (WebAuthn): preparado para conectarlo en una etapa siguiente.

Qué ya está listo:
  * Tabla `credencial_webauthn` con Row-Level Security (migración 002): id de la credencial,
    clave pública COSE, contador de firmas, transportes y AAGUID. Nunca hay clave privada en el servidor.
  * Configuración `WEBAUTHN_RP_ID` (el dominio, p. ej. portal.recibove.com) y `WEBAUTHN_RP_NOMBRE`.
  * Las funciones de abajo para listar, guardar, usar y borrar credenciales, con las reglas de
    seguridad que no dependen de la biblioteca (contador que no retrocede, una empresa por credencial).

Qué falta para encenderlo:
  1. Instalar `webauthn` (py_webauthn de Duo Labs) y agregar al frontend las llamadas
     `navigator.credentials.create()` y `navigator.credentials.get()` (un archivo JS propio,
     permitido por la CSP `script-src 'self'`).
  2. Rutas `/cuenta/llaves/registrar` y `/ingresar/llave`, que guardan el *challenge* en la ficha
     del ingreso pendiente (como el código OTP) y llaman a `generate_registration_options`,
     `verify_registration_response`, `generate_authentication_options` y
     `verify_authentication_response` con `RP_ID` y el origen `URL_BASE`.
  3. Exigir `user_verification="required"`: la passkey cuenta como contraseña + segundo factor.
"""
from __future__ import annotations

from ..nucleo import configuracion as conf
from ..nucleo.bd import conexion
from .servicio import ErrorAcceso, Sesion

RP_ID = conf.WEBAUTHN_RP_ID
RP_NOMBRE = conf.WEBAUTHN_RP_NOMBRE


def listar(sesion: Sesion) -> list[dict]:
    with conexion(sesion.empresa_id) as con:
        return con.execute("""SELECT id, nombre, transportes, creada_en, ultimo_uso FROM credencial_webauthn
                              WHERE usuario_id = %s::uuid ORDER BY creada_en""", (sesion.usuario_id,)).fetchall()


def guardar(sesion: Sesion, credencial_id: bytes, clave_publica: bytes, contador: int, transportes: list[str],
            aaguid: str | None = None, nombre: str = "Llave de acceso") -> str:
    """Se llama después de `verify_registration_response` con los datos ya verificados."""
    with conexion(sesion.empresa_id) as con:
        return str(con.execute(
            """INSERT INTO credencial_webauthn (empresa_id, usuario_id, credencial_id, clave_publica, contador, transportes,
                                                aaguid, nombre)
               VALUES (%s::uuid, %s::uuid, %s, %s, %s, %s, %s::uuid, %s) RETURNING id""",
            (sesion.empresa_id, sesion.usuario_id, credencial_id, clave_publica, contador, transportes, aaguid,
             nombre[:60])).fetchone()["id"])


def registrar_uso(empresa_id: str, credencial_id: bytes, contador_nuevo: int) -> None:
    """Después de `verify_authentication_response`. Un contador que no avanza indica una llave clonada."""
    with conexion(empresa_id) as con:
        r = con.execute("""UPDATE credencial_webauthn SET contador = %s, ultimo_uso = now()
                           WHERE credencial_id = %s AND (contador = 0 OR %s > contador) RETURNING id""",
                        (contador_nuevo, credencial_id, contador_nuevo)).fetchone()
    if r is None:
        raise ErrorAcceso("Esta llave de acceso no es válida. Usa tu contraseña y avisa al administrador.")


def eliminar(sesion: Sesion, credencial: str) -> None:
    with conexion(sesion.empresa_id) as con:
        con.execute("DELETE FROM credencial_webauthn WHERE id = %s::uuid AND usuario_id = %s::uuid",
                    (credencial, sesion.usuario_id))
