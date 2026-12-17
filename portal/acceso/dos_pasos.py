"""Verificación en dos pasos con aplicación autenticadora (TOTP) y códigos de recuperación.

Flujo de activación:
  1. `preparar(sesion)` crea un secreto nuevo, lo guarda cifrado y *pendiente* (sin fecha de activación)
     y devuelve el QR y el texto para escribirlo a mano.
  2. La persona lo escanea con Google Authenticator o Microsoft Authenticator y escribe el código.
  3. `activar(sesion, codigo)` comprueba el código, marca el autenticador como activo y entrega
     10 códigos de recuperación de un solo uso (se muestran una sola vez).

Superadministradores, administradores y operadores no pueden desactivarlo (su rol lo exige).
Si alguien pierde el teléfono y los códigos, un administrador puede `restablecer` su 2FA.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..nucleo.bd import conexion
from . import correo, totp
from .servicio import ROLES_ADMINISTRATIVOS, ErrorAcceso, Sesion, _evento, _usuario_de_mi_empresa, _exigir_rango


@dataclass
class Activacion:
    secreto_legible: str
    uri: str
    qr: str          # data:image/svg+xml;… para un <img>


def estado(sesion: Sesion) -> dict:
    with conexion(sesion.empresa_id) as con:
        quedan = con.execute("""SELECT count(*) AS n FROM codigo_recuperacion
                                WHERE usuario_id = %s::uuid AND usado_en IS NULL""", (sesion.usuario_id,)).fetchone()["n"]
    return {"activo": sesion.totp_activo, "obligatorio": sesion.requiere_totp, "codigos_restantes": quedan,
            "activado_en": sesion.usuario.get("totp_activado_en")}


def preparar(sesion: Sesion) -> Activacion:
    if sesion.totp_activo:
        raise ErrorAcceso("Ya tienes la verificación en dos pasos activada.")
    secreto = totp.nuevo_secreto()
    with conexion(sesion.empresa_id) as con:
        con.execute("UPDATE usuario SET totp_secreto = %s, totp_activado_en = NULL, totp_ultimo_paso = NULL "
                    "WHERE id = %s::uuid", (totp.cifrar_secreto(secreto, sesion.usuario_id), sesion.usuario_id))
    cuenta = sesion.usuario["correo"] or sesion.usuario["documento"]
    enlace = totp.uri(secreto, cuenta)
    return Activacion(totp.secreto_legible(secreto), enlace, totp.qr_svg_data_uri(enlace))


def pendiente(sesion: Sesion) -> Activacion | None:
    """Vuelve a mostrar el QR de una activación iniciada (por ejemplo, tras un código mal escrito)."""
    with conexion(sesion.empresa_id) as con:
        g = con.execute("SELECT totp_secreto, totp_activado_en FROM usuario WHERE id = %s::uuid",
                        (sesion.usuario_id,)).fetchone()
    if not g["totp_secreto"] or g["totp_activado_en"] is not None:
        return None
    secreto = totp.descifrar_secreto(g["totp_secreto"], sesion.usuario_id)
    enlace = totp.uri(secreto, sesion.usuario["correo"] or sesion.usuario["documento"])
    return Activacion(totp.secreto_legible(secreto), enlace, totp.qr_svg_data_uri(enlace))


def _nuevos_codigos(con, sesion: Sesion) -> list[str]:
    codigos = totp.nuevos_codigos_recuperacion()
    con.execute("DELETE FROM codigo_recuperacion WHERE usuario_id = %s::uuid", (sesion.usuario_id,))
    for c in codigos:
        con.execute("INSERT INTO codigo_recuperacion (empresa_id, usuario_id, codigo_hash) VALUES (%s::uuid, %s::uuid, %s)",
                    (sesion.empresa_id, sesion.usuario_id, totp.resumen_recuperacion(c)))
    return codigos


def _codigo_actual_valido(con, sesion: Sesion, codigo: str) -> bool:
    g = con.execute("SELECT totp_secreto, totp_ultimo_paso FROM usuario WHERE id = %s::uuid",
                    (sesion.usuario_id,)).fetchone()
    if not g["totp_secreto"]:
        return False
    paso = totp.verificar(totp.descifrar_secreto(g["totp_secreto"], sesion.usuario_id), codigo, g["totp_ultimo_paso"])
    return paso is not None and con.execute(
        """UPDATE usuario SET totp_ultimo_paso = %s WHERE id = %s::uuid
           AND (totp_ultimo_paso IS NULL OR totp_ultimo_paso < %s) RETURNING id""",
        (paso, sesion.usuario_id, paso)).fetchone() is not None


def activar(sesion: Sesion, codigo: str, ip: str | None = None, navegador: str | None = None) -> list[str]:
    """Confirma el primer código del autenticador. Devuelve los 10 códigos de recuperación."""
    error, codigos = None, []
    with conexion(sesion.empresa_id) as con:
        if not _codigo_actual_valido(con, sesion, codigo):
            _evento(con, sesion.empresa_id, sesion.usuario_id, "totp_activacion_fallida", sesion.usuario["correo"], ip, navegador)
            error = ErrorAcceso("El código no coincide. Revisa que la hora de tu teléfono sea automática e inténtalo de nuevo.")
        else:
            con.execute("UPDATE usuario SET totp_activado_en = now() WHERE id = %s::uuid", (sesion.usuario_id,))
            codigos = _nuevos_codigos(con, sesion)
            # Las demás sesiones se abrieron sin el autenticador: se cierran
            con.execute("""UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'totp_activado'
                           WHERE usuario_id = %s::uuid AND id <> %s::uuid AND cerrada_en IS NULL""",
                        (sesion.usuario_id, sesion.id))
            _evento(con, sesion.empresa_id, sesion.usuario_id, "totp_activado", sesion.usuario["correo"], ip, navegador)
            correo.enviar(con, sesion.usuario["correo"], "Activaste la verificación en dos pasos",
                          f"Hola {sesion.usuario['nombre']}:\n\nDesde ahora, al ingresar te pediremos el código de tu "
                          "aplicación autenticadora.\nSi no fuiste tú, avisa de inmediato al administrador de tu empresa.")
    if error:
        raise error
    return codigos


def regenerar_codigos(sesion: Sesion, codigo: str, ip: str | None = None, navegador: str | None = None) -> list[str]:
    """Anula los códigos de recuperación anteriores y entrega 10 nuevos. Pide un código del autenticador."""
    if not sesion.totp_activo:
        raise ErrorAcceso("Primero activa la verificación en dos pasos.")
    error, codigos = None, []
    with conexion(sesion.empresa_id) as con:
        if not _codigo_actual_valido(con, sesion, codigo):
            error = ErrorAcceso("El código del autenticador no es correcto.")
        else:
            codigos = _nuevos_codigos(con, sesion)
            _evento(con, sesion.empresa_id, sesion.usuario_id, "codigos_recuperacion_regenerados", sesion.usuario["correo"],
                    ip, navegador)
    if error:
        raise error
    return codigos


def desactivar(sesion: Sesion, clave: str, codigo: str, ip: str | None = None, navegador: str | None = None) -> None:
    """Solo para quien no está obligado (p. ej. un trabajador). Pide contraseña y código actual."""
    from . import claves
    if sesion.requiere_totp:
        raise ErrorAcceso("Tu rol exige la verificación en dos pasos: no se puede desactivar.")
    if not sesion.totp_activo:
        raise ErrorAcceso("La verificación en dos pasos no está activada.")
    error = None
    with conexion(sesion.empresa_id) as con:
        guardada = con.execute("SELECT clave_cifrada FROM usuario WHERE id = %s::uuid", (sesion.usuario_id,)).fetchone()
        if not claves.verificar_clave(clave or "", guardada["clave_cifrada"]):
            error = ErrorAcceso("La contraseña no es correcta.")
        elif not _codigo_actual_valido(con, sesion, codigo):
            error = ErrorAcceso("El código del autenticador no es correcto.")
        else:
            con.execute("UPDATE usuario SET totp_secreto = NULL, totp_activado_en = NULL, totp_ultimo_paso = NULL "
                        "WHERE id = %s::uuid", (sesion.usuario_id,))
            con.execute("DELETE FROM codigo_recuperacion WHERE usuario_id = %s::uuid", (sesion.usuario_id,))
            _evento(con, sesion.empresa_id, sesion.usuario_id, "totp_desactivado", sesion.usuario["correo"], ip, navegador)
            correo.enviar(con, sesion.usuario["correo"], "Desactivaste la verificación en dos pasos",
                          f"Hola {sesion.usuario['nombre']}:\n\nYa no se pedirá el código de tu aplicación autenticadora.\n"
                          "Si no fuiste tú, cambia tu contraseña y avisa al administrador de tu empresa.")
    if error:
        raise error


def restablecer(sesion: Sesion, usuario_id: str, ip: str | None = None) -> None:
    """El administrador quita el autenticador de alguien que perdió el teléfono y sus códigos.

    En su próximo ingreso recibirá el código por correo y, si su rol lo exige, deberá activar uno nuevo.
    """
    if usuario_id == sesion.usuario_id:
        raise ErrorAcceso("No puedes restablecer tu propia verificación en dos pasos. Pídeselo a otro administrador.")
    with conexion(sesion.empresa_id) as con:
        u = _usuario_de_mi_empresa(con, usuario_id)
        _exigir_rango(sesion, u)
        con.execute("UPDATE usuario SET totp_secreto = NULL, totp_activado_en = NULL, totp_ultimo_paso = NULL "
                    "WHERE id = %s::uuid", (usuario_id,))
        con.execute("DELETE FROM codigo_recuperacion WHERE usuario_id = %s::uuid", (usuario_id,))
        con.execute("""UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'totp_restablecido'
                       WHERE usuario_id = %s::uuid AND cerrada_en IS NULL""", (usuario_id,))
        _evento(con, sesion.empresa_id, usuario_id, "totp_restablecido", u["correo"] or u["documento"], ip, None,
                por=sesion.usuario["correo"], administrativo=bool(u["roles"] & ROLES_ADMINISTRATIVOS))
        if u["correo"]:
            correo.enviar(con, u["correo"], "Restablecieron tu verificación en dos pasos",
                          f"Hola {u['nombre']}:\n\n{sesion.usuario['nombre']} quitó tu aplicación autenticadora. "
                          "En tu próximo ingreso te enviaremos un código por correo y podrás activar una nueva.")
