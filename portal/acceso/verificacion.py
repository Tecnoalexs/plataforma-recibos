"""Verificación del correo electrónico.

Un correo queda verificado de dos formas:
  * al escribir el código de 6 dígitos que llegó a ese correo durante el ingreso (lo hace `servicio`);
  * con el enlace de un solo uso que envía `enviar_enlace` (vence en 24 horas).

Solo a un correo verificado se le envían enlaces para restablecer la contraseña.
"""
from __future__ import annotations

from ..nucleo import configuracion as conf
from ..nucleo.bd import conexion
from . import correo, fichas
from .servicio import ErrorAcceso, Sesion, _evento, _id, _ip_limitada, _registrar_intento_ip


def enviar_enlace(sesion: Sesion, ip: str | None = None) -> None:
    if not sesion.usuario["correo"]:
        raise ErrorAcceso("Tu cuenta no tiene correo. Pídele a tu administrador que lo agregue.")
    if sesion.usuario["correo_verificado_en"] is not None:
        raise ErrorAcceso("Tu correo ya está verificado.")
    with conexion(sesion.empresa_id) as con:
        recientes = con.execute("""SELECT count(*) AS n FROM verificacion_correo
                                   WHERE usuario_id = %s::uuid AND creado_en > now() - interval '1 hour'""",
                                (sesion.usuario_id,)).fetchone()["n"]
        if recientes >= 3:
            raise ErrorAcceso("Ya te enviamos 3 enlaces en la última hora. Revisa tu correo o inténtalo más tarde.")
        con.execute("""UPDATE verificacion_correo SET anulado_en = now()
                       WHERE usuario_id = %s::uuid AND usado_en IS NULL AND anulado_en IS NULL""", (sesion.usuario_id,))
        token, token_hash = fichas.nuevo_token()
        con.execute("""INSERT INTO verificacion_correo (empresa_id, usuario_id, correo, token_hash, expira_en)
                       VALUES (%s::uuid, %s::uuid, %s, %s, now() + make_interval(hours => %s::int))""",
                    (sesion.empresa_id, sesion.usuario_id, sesion.usuario["correo"], token_hash, conf.HORAS_ENLACE_VERIFICACION))
        correo.enviar(con, sesion.usuario["correo"], "Verifica tu correo",
                      f"Hola {sesion.usuario['nombre']}:\n\nPara confirmar que este correo es tuyo entra en este enlace "
                      f"(vence en {conf.HORAS_ENLACE_VERIFICACION} horas y sirve una sola vez):\n"
                      f"{conf.URL_BASE}/correo/verificar?t={token}")
        _evento(con, sesion.empresa_id, sesion.usuario_id, "verificacion_enviada", sesion.usuario["correo"], ip, None)


def verificar(token: str | None, ip: str | None = None, navegador: str | None = None) -> bool:
    """Marca el correo como verificado. False si el enlace no es válido, venció o el correo cambió."""
    if not token or len(token) > 100:
        return False
    with conexion() as con:
        if _ip_limitada(con, ip, "verificacion", conf.MAX_INTENTOS_IP, 15):
            return False
        v = con.execute("SELECT * FROM acceso_verificacion_por_token(%s)", (fichas.resumen(token),)).fetchone()
        if v is None:
            _registrar_intento_ip(con, ip, "verificacion")
            return False
    with conexion(v["empresa_id"]) as con:
        usado = con.execute("""UPDATE verificacion_correo SET usado_en = now()
                               WHERE id = %s::uuid AND usado_en IS NULL AND anulado_en IS NULL RETURNING id""",
                            (_id(v["verificacion_id"]),)).fetchone()
        if usado is None:
            return False
        r = con.execute("""UPDATE usuario SET correo_verificado_en = now()
                           WHERE id = %s::uuid AND correo = %s RETURNING id""",
                        (_id(v["usuario_id"]), v["correo"])).fetchone()
        if r is None:      # el correo de la cuenta cambió desde que se envió el enlace
            return False
        _evento(con, v["empresa_id"], v["usuario_id"], "correo_verificado", v["correo"], ip, navegador, via="enlace")
    return True
