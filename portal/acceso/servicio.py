"""Lógica del módulo de acceso. No sabe nada de páginas web: recibe datos y devuelve resultados.

Regla importante: dentro de un bloque `with conexion(...)`, si se lanza un error la transacción
se deshace. Por eso, cuando hay que GUARDAR algo y luego avisar un error (por ejemplo, contar un
intento fallido), el error se prepara dentro del bloque y se lanza después de cerrarlo.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import psycopg

from ..nucleo import configuracion as conf
from ..nucleo.bd import conexion
from . import claves, correo, fichas

ROLES_VALIDOS = ("admin", "analista", "firmante")

MENSAJE_GENERICO = ("Correo o contraseña incorrectos. Si fallas 5 veces seguidas, la cuenta se bloquea "
                    f"{conf.MINUTOS_BLOQUEO} minutos.")


# ---------------------------------------------------------------------------------- tipos
class ErrorAcceso(Exception):
    """Error que se le muestra a la persona. `reiniciar=True` indica volver a la pantalla de ingreso."""

    def __init__(self, mensaje: str, reiniciar: bool = False):
        super().__init__(mensaje)
        self.mensaje = mensaje
        self.reiniciar = reiniciar


class ErrorValidacion(ErrorAcceso):
    """Uno o varios datos del formulario no cumplen las reglas."""

    def __init__(self, errores: list[str]):
        super().__init__(" ".join(errores))
        self.errores = errores


@dataclass
class IngresoPendiente:
    ficha: str               # va a una cookie del navegador mientras se escribe el código
    destino: str             # correo oculto: m***z@empresa.com
    codigo_demo: str | None  # solo en modo demostración


@dataclass
class NuevaSesion:
    token: str               # va a la cookie "sesion"
    debe_cambiar_clave: bool


@dataclass
class Sesion:
    id: str
    token: str
    usuario: dict
    empresa: dict
    roles: set[str] = field(default_factory=set)

    @property
    def empresa_id(self) -> str:
        return str(self.usuario["empresa_id"])

    @property
    def usuario_id(self) -> str:
        return str(self.usuario["id"])

    def tiene_rol(self, *roles: str) -> bool:
        return bool(self.roles & set(roles))


# ---------------------------------------------------------------------------------- apoyo
def _ahora() -> datetime:
    return datetime.now(timezone.utc)


def _id(valor) -> str | None:
    return None if valor is None else str(valor)


def _evento(con, empresa_id, usuario_id, evento: str, correo_: str | None = None, ip: str | None = None,
            navegador: str | None = None, **detalle) -> None:
    """Registra un evento en la bitácora de accesos."""
    con.execute("SELECT acceso_registrar_evento(%s::uuid, %s::uuid, %s, %s, %s, %s, %s::jsonb)",
                (_id(empresa_id), _id(usuario_id), evento, correo_, ip, navegador,
                 json.dumps(detalle, ensure_ascii=False, default=str)))


def _crear_sesion(con, empresa_id, usuario_id, ip, navegador) -> str:
    token, token_hash = fichas.nuevo_token()
    con.execute(
        """INSERT INTO sesion (empresa_id, usuario_id, token_hash, expira_en, ip, navegador)
           VALUES (%s::uuid, %s::uuid, %s, now() + make_interval(hours => %s::int), %s, %s)""",
        (_id(empresa_id), _id(usuario_id), token_hash, conf.HORAS_SESION_MAXIMA, ip, (navegador or "")[:300]))
    return token


def _normalizar_correo(valor: str | None) -> str:
    return (valor or "").strip().lower()[:254]


# ---------------------------------------------------------------------------------- ingreso
def iniciar_ingreso(correo_: str, clave: str, ip: str | None = None, navegador: str | None = None) -> IngresoPendiente:
    """Paso 1: correo y contraseña. Si son correctos, envía un código de 6 dígitos al correo."""
    correo_ = _normalizar_correo(correo_)
    clave = clave or ""
    with conexion() as con:
        u = con.execute("SELECT * FROM acceso_buscar_por_correo(%s)", (correo_,)).fetchone()
        if u is None:
            claves.verificar_clave(clave, claves.CLAVE_FALSA)   # misma demora que con un correo real
            _evento(con, None, None, "ingreso_fallido", correo_, ip, navegador, motivo="correo_desconocido")
    if u is None:
        raise ErrorAcceso(MENSAJE_GENERICO)

    clave_ok = claves.verificar_clave(clave, u["clave_cifrada"])
    bloqueado = u["bloqueado_hasta"] is not None and u["bloqueado_hasta"] > _ahora()
    error = None
    with conexion(u["empresa_id"]) as con:
        if bloqueado:
            _evento(con, u["empresa_id"], u["usuario_id"], "ingreso_bloqueado", correo_, ip, navegador,
                    hasta=u["bloqueado_hasta"])
            error = ErrorAcceso(MENSAJE_GENERICO)
        elif not u["activo"] or not u["empresa_activa"]:
            _evento(con, u["empresa_id"], u["usuario_id"], "ingreso_rechazado", correo_, ip, navegador,
                    motivo="usuario_o_empresa_inactivos")
            error = ErrorAcceso(MENSAJE_GENERICO)
        elif not clave_ok:
            # Si un bloqueo anterior ya venció, se empieza a contar de nuevo desde 1
            r = con.execute(
                """UPDATE usuario SET
                     intentos_fallidos = CASE WHEN bloqueado_hasta IS NOT NULL AND bloqueado_hasta <= now()
                                              THEN 1 ELSE intentos_fallidos + 1 END,
                     bloqueado_hasta = CASE WHEN (CASE WHEN bloqueado_hasta IS NOT NULL AND bloqueado_hasta <= now()
                                                       THEN 1 ELSE intentos_fallidos + 1 END) >= %(max)s::int
                                            THEN now() + make_interval(mins => %(min)s::int) ELSE NULL END
                   WHERE id = %(id)s::uuid RETURNING intentos_fallidos, bloqueado_hasta""",
                {"max": conf.MAX_INTENTOS_CLAVE, "min": conf.MINUTOS_BLOQUEO, "id": _id(u["usuario_id"])}).fetchone()
            _evento(con, u["empresa_id"], u["usuario_id"], "ingreso_fallido", correo_, ip, navegador,
                    motivo="clave_incorrecta", intentos=r["intentos_fallidos"])
            if r["bloqueado_hasta"] is not None:
                _evento(con, u["empresa_id"], u["usuario_id"], "cuenta_bloqueada", correo_, ip, navegador,
                        hasta=r["bloqueado_hasta"])
            error = ErrorAcceso(MENSAJE_GENERICO)
        else:
            con.execute("UPDATE usuario SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id = %s::uuid",
                        (_id(u["usuario_id"]),))
            # Un solo código vigente por usuario: se anulan los anteriores
            con.execute("""UPDATE codigo_otp SET anulado_en = now()
                           WHERE usuario_id = %s::uuid AND proposito = 'ingreso' AND usado_en IS NULL AND anulado_en IS NULL""",
                        (_id(u["usuario_id"]),))
            codigo = fichas.nuevo_codigo()
            ficha, ficha_hash = fichas.nuevo_token()
            con.execute(
                """INSERT INTO codigo_otp (empresa_id, usuario_id, proposito, ficha_hash, codigo_hash, expira_en)
                   VALUES (%s::uuid, %s::uuid, 'ingreso', %s, %s, now() + make_interval(mins => %s::int))""",
                (_id(u["empresa_id"]), _id(u["usuario_id"]), ficha_hash, fichas.resumen_codigo(codigo),
                 conf.MINUTOS_CODIGO_OTP))
            correo.enviar(con, correo_, "Tu código de acceso",
                          f"Hola {u['nombre']}:\n\nTu código de acceso es {codigo}. Vence en {conf.MINUTOS_CODIGO_OTP} minutos.\n\n"
                          "Si no intentaste entrar, cambia tu contraseña: alguien la conoce.")
            _evento(con, u["empresa_id"], u["usuario_id"], "clave_correcta", correo_, ip, navegador)
    if error:
        raise error
    return IngresoPendiente(ficha, fichas.ocultar_correo(correo_), codigo if conf.MODO_DEMO else None)


def completar_ingreso(ficha: str | None, codigo: str, ip: str | None = None, navegador: str | None = None) -> NuevaSesion:
    """Paso 2: el código de 6 dígitos. Si es correcto, abre la sesión."""
    if not ficha:
        raise ErrorAcceso("Tu ingreso venció. Escribe de nuevo tu correo y contraseña.", reiniciar=True)
    with conexion() as con:
        p = con.execute("SELECT * FROM acceso_pendiente_por_ficha(%s)", (fichas.resumen(ficha),)).fetchone()
    if p is None or p["usado_en"] or p["anulado_en"] or p["expira_en"] <= _ahora():
        raise ErrorAcceso("El código venció o ya se usó. Escribe de nuevo tu correo y contraseña.", reiniciar=True)

    error, resultado = None, None
    with conexion(p["empresa_id"]) as con:
        u = con.execute("SELECT activo, debe_cambiar_clave, correo FROM usuario WHERE id = %s::uuid",
                        (_id(p["usuario_id"]),)).fetchone()
        if u is None or not u["activo"]:
            error = ErrorAcceso(MENSAJE_GENERICO, reiniciar=True)
        elif not fichas.codigo_correcto(codigo or "", p["codigo_hash"]):
            r = con.execute(
                """UPDATE codigo_otp SET intentos = intentos + 1,
                     anulado_en = CASE WHEN intentos + 1 >= %s::int THEN now() ELSE NULL END
                   WHERE id = %s::uuid RETURNING intentos""",
                (conf.MAX_INTENTOS_CODIGO, _id(p["otp_id"]))).fetchone()
            _evento(con, p["empresa_id"], p["usuario_id"], "codigo_incorrecto", u["correo"], ip, navegador,
                    intentos=r["intentos"])
            restantes = conf.MAX_INTENTOS_CODIGO - r["intentos"]
            if restantes <= 0:
                error = ErrorAcceso("Superaste los intentos permitidos. Escribe de nuevo tu correo y contraseña.",
                                    reiniciar=True)
            else:
                error = ErrorAcceso(f"Código incorrecto. Te queda{'n' if restantes > 1 else ''} {restantes} "
                                    f"intento{'s' if restantes > 1 else ''}.")
        else:
            usado = con.execute("UPDATE codigo_otp SET usado_en = now() WHERE id = %s::uuid AND usado_en IS NULL "
                                "AND anulado_en IS NULL RETURNING id", (_id(p["otp_id"]),)).fetchone()
            if usado is None:
                error = ErrorAcceso("El código ya se usó. Escribe de nuevo tu correo y contraseña.", reiniciar=True)
            else:
                token = _crear_sesion(con, p["empresa_id"], p["usuario_id"], ip, navegador)
                con.execute("UPDATE usuario SET ultimo_ingreso = now() WHERE id = %s::uuid", (_id(p["usuario_id"]),))
                _evento(con, p["empresa_id"], p["usuario_id"], "ingreso_exitoso", u["correo"], ip, navegador)
                resultado = NuevaSesion(token, u["debe_cambiar_clave"])
    if error:
        raise error
    return resultado


# ---------------------------------------------------------------------------------- sesiones
def validar_sesion(token: str | None) -> Sesion | None:
    """Se llama en cada petición. Devuelve la sesión o None si no existe, venció o fue cerrada."""
    if not token or len(token) > 100:
        return None
    with conexion() as con:
        s = con.execute("SELECT * FROM acceso_sesion_por_token(%s, %s::int)",
                        (fichas.resumen(token), conf.MINUTOS_INACTIVIDAD)).fetchone()
    if s is None:
        return None
    with conexion(s["empresa_id"]) as con:
        u = con.execute("""SELECT id, empresa_id, nombre, correo, activo, debe_cambiar_clave, ultimo_ingreso,
                                  clave_cambiada_en FROM usuario WHERE id = %s::uuid""", (_id(s["usuario_id"]),)).fetchone()
        e = con.execute("SELECT id, rif, razon_social, activa FROM empresa WHERE id = %s::uuid",
                        (_id(s["empresa_id"]),)).fetchone()
        if u is None or not u["activo"] or e is None or not e["activa"]:
            con.execute("UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'usuario_inactivo' WHERE id = %s::uuid",
                        (_id(s["sesion_id"]),))
            return None
        roles = {r["rol"] for r in con.execute("SELECT rol FROM usuario_rol WHERE usuario_id = %s::uuid",
                                               (_id(u["id"]),)).fetchall()}
        # Se actualiza la última actividad como máximo una vez por minuto
        if s["ultima_actividad"] < _ahora() - timedelta(minutes=1):
            con.execute("UPDATE sesion SET ultima_actividad = now() WHERE id = %s::uuid", (_id(s["sesion_id"]),))
    return Sesion(id=str(s["sesion_id"]), token=token, usuario=u, empresa=e, roles=roles)


def cerrar_sesion(sesion: Sesion, ip: str | None = None, navegador: str | None = None) -> None:
    with conexion(sesion.empresa_id) as con:
        con.execute("UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'salida' WHERE id = %s::uuid AND cerrada_en IS NULL",
                    (sesion.id,))
        _evento(con, sesion.empresa_id, sesion.usuario_id, "salida", sesion.usuario["correo"], ip, navegador)


def cerrar_otras_sesiones(sesion: Sesion, ip: str | None = None, navegador: str | None = None) -> int:
    with conexion(sesion.empresa_id) as con:
        n = len(con.execute("""UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'cerrada_por_el_usuario'
                               WHERE usuario_id = %s::uuid AND id <> %s::uuid AND cerrada_en IS NULL RETURNING id""",
                            (sesion.usuario_id, sesion.id)).fetchall())
        _evento(con, sesion.empresa_id, sesion.usuario_id, "otras_sesiones_cerradas", sesion.usuario["correo"], ip,
                navegador, cantidad=n)
    return n


def sesiones_activas(sesion: Sesion) -> list[dict]:
    with conexion(sesion.empresa_id) as con:
        filas = con.execute(
            """SELECT id, creada_en, ultima_actividad, ip, navegador FROM sesion
               WHERE usuario_id = %s::uuid AND cerrada_en IS NULL AND expira_en > now()
                 AND ultima_actividad > now() - make_interval(mins => %s::int)
               ORDER BY ultima_actividad DESC""", (sesion.usuario_id, conf.MINUTOS_INACTIVIDAD)).fetchall()
    for f in filas:
        f["es_esta"] = str(f["id"]) == sesion.id
    return filas


# ---------------------------------------------------------------------------------- contraseñas
def cambiar_clave(sesion: Sesion, actual: str, nueva: str, confirmacion: str, ip: str | None = None,
                  navegador: str | None = None) -> None:
    """Cambio de contraseña con la sesión abierta. Cierra las demás sesiones del usuario."""
    with conexion(sesion.empresa_id) as con:
        guardada = con.execute("SELECT clave_cifrada FROM usuario WHERE id = %s::uuid",
                               (sesion.usuario_id,)).fetchone()["clave_cifrada"]
    errores = []
    if not claves.verificar_clave(actual or "", guardada):
        errores.append("La contraseña actual no es correcta.")
    if (nueva or "") != (confirmacion or ""):
        errores.append("La nueva contraseña y su confirmación no coinciden.")
    errores += claves.errores_de_politica(nueva or "", sesion.usuario["correo"], sesion.usuario["nombre"])
    if nueva and claves.verificar_clave(nueva, guardada):
        errores.append("La nueva contraseña debe ser distinta de la actual.")
    if errores:
        with conexion(sesion.empresa_id) as con:
            _evento(con, sesion.empresa_id, sesion.usuario_id, "cambio_clave_rechazado", sesion.usuario["correo"], ip,
                    navegador, motivos=errores)
        raise ErrorValidacion(errores)
    with conexion(sesion.empresa_id) as con:
        con.execute("""UPDATE usuario SET clave_cifrada = %s, debe_cambiar_clave = false, clave_cambiada_en = now()
                       WHERE id = %s::uuid""", (claves.cifrar_clave(nueva), sesion.usuario_id))
        con.execute("""UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'cambio_de_clave'
                       WHERE usuario_id = %s::uuid AND id <> %s::uuid AND cerrada_en IS NULL""",
                    (sesion.usuario_id, sesion.id))
        _evento(con, sesion.empresa_id, sesion.usuario_id, "clave_cambiada", sesion.usuario["correo"], ip, navegador)
        correo.enviar(con, sesion.usuario["correo"], "Tu contraseña cambió",
                      f"Hola {sesion.usuario['nombre']}:\n\nTu contraseña se cambió y se cerraron tus otras sesiones.\n"
                      "Si no fuiste tú, usa «Olvidé mi contraseña» de inmediato y avisa al administrador de tu empresa.")


def solicitar_recuperacion(correo_: str, ip: str | None = None, navegador: str | None = None) -> None:
    """«Olvidé mi contraseña». Responde igual exista o no el correo, para no revelar quién tiene cuenta."""
    correo_ = _normalizar_correo(correo_)
    with conexion() as con:
        u = con.execute("SELECT * FROM acceso_buscar_por_correo(%s)", (correo_,)).fetchone()
        if u is None or not u["activo"] or not u["empresa_activa"]:
            _evento(con, None, None, "recuperacion_solicitada", correo_, ip, navegador, motivo="correo_no_valido")
            return
    with conexion(u["empresa_id"]) as con:
        recientes = con.execute("""SELECT count(*) AS n FROM restablecimiento_clave
                                   WHERE usuario_id = %s::uuid AND creado_en > now() - interval '1 hour'""",
                                (_id(u["usuario_id"]),)).fetchone()["n"]
        if recientes >= 3:   # máximo 3 enlaces por hora
            _evento(con, u["empresa_id"], u["usuario_id"], "recuperacion_limitada", correo_, ip, navegador)
            return
        con.execute("""UPDATE restablecimiento_clave SET anulado_en = now()
                       WHERE usuario_id = %s::uuid AND usado_en IS NULL AND anulado_en IS NULL""", (_id(u["usuario_id"]),))
        token, token_hash = fichas.nuevo_token()
        con.execute("""INSERT INTO restablecimiento_clave (empresa_id, usuario_id, token_hash, expira_en, ip)
                       VALUES (%s::uuid, %s::uuid, %s, now() + make_interval(mins => %s::int), %s)""",
                    (_id(u["empresa_id"]), _id(u["usuario_id"]), token_hash, conf.MINUTOS_ENLACE_RECUPERACION, ip))
        enlace = f"{conf.URL_BASE}/clave/restablecer?t={token}"
        correo.enviar(con, correo_, "Restablece tu contraseña",
                      f"Hola {u['nombre']}:\n\nPara crear una contraseña nueva entra en este enlace "
                      f"(vence en {conf.MINUTOS_ENLACE_RECUPERACION} minutos y sirve una sola vez):\n{enlace}\n\n"
                      "Si no lo pediste, ignora este correo: tu contraseña no cambia.")
        _evento(con, u["empresa_id"], u["usuario_id"], "recuperacion_solicitada", correo_, ip, navegador)


def enlace_valido(token: str | None) -> bool:
    if not token or len(token) > 100:
        return False
    with conexion() as con:
        return con.execute("SELECT 1 FROM acceso_restablecimiento_por_token(%s)",
                           (fichas.resumen(token),)).fetchone() is not None


def restablecer_clave(token: str | None, nueva: str, confirmacion: str, ip: str | None = None,
                      navegador: str | None = None) -> None:
    """Crea la contraseña nueva desde el enlace del correo. Desbloquea la cuenta y cierra todas sus sesiones."""
    if not enlace_valido(token):
        raise ErrorAcceso("El enlace no es válido o ya venció. Pide uno nuevo.")
    with conexion() as con:
        r = con.execute("SELECT * FROM acceso_restablecimiento_por_token(%s)", (fichas.resumen(token),)).fetchone()
    with conexion(r["empresa_id"]) as con:
        u = con.execute("SELECT nombre, correo FROM usuario WHERE id = %s::uuid", (_id(r["usuario_id"]),)).fetchone()
    errores = []
    if (nueva or "") != (confirmacion or ""):
        errores.append("La nueva contraseña y su confirmación no coinciden.")
    errores += claves.errores_de_politica(nueva or "", u["correo"], u["nombre"])
    if errores:
        raise ErrorValidacion(errores)
    with conexion(r["empresa_id"]) as con:
        usado = con.execute("""UPDATE restablecimiento_clave SET usado_en = now()
                               WHERE id = %s::uuid AND usado_en IS NULL AND anulado_en IS NULL AND expira_en > now()
                               RETURNING id""", (_id(r["restablecimiento_id"]),)).fetchone()
        if usado is None:   # se usó en otra pestaña al mismo tiempo: no se cambia nada
            raise ErrorAcceso("El enlace ya se usó. Pide uno nuevo.")
        con.execute("""UPDATE usuario SET clave_cifrada = %s, intentos_fallidos = 0, bloqueado_hasta = NULL,
                         debe_cambiar_clave = false, clave_cambiada_en = now() WHERE id = %s::uuid""",
                    (claves.cifrar_clave(nueva), _id(r["usuario_id"])))
        con.execute("""UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'restablecimiento_de_clave'
                       WHERE usuario_id = %s::uuid AND cerrada_en IS NULL""", (_id(r["usuario_id"]),))
        con.execute("""UPDATE codigo_otp SET anulado_en = now()
                       WHERE usuario_id = %s::uuid AND usado_en IS NULL AND anulado_en IS NULL""", (_id(r["usuario_id"]),))
        _evento(con, r["empresa_id"], r["usuario_id"], "clave_restablecida", u["correo"], ip, navegador)
        correo.enviar(con, u["correo"], "Tu contraseña cambió",
                      f"Hola {u['nombre']}:\n\nTu contraseña se restableció y se cerraron todas tus sesiones.\n"
                      "Si no fuiste tú, avisa de inmediato al administrador de tu empresa.")


# ---------------------------------------------------------------------------------- administración
def listar_usuarios(sesion: Sesion) -> list[dict]:
    with conexion(sesion.empresa_id) as con:
        filas = con.execute(
            """SELECT u.id, u.nombre, u.correo, u.activo, u.debe_cambiar_clave, u.intentos_fallidos,
                      u.bloqueado_hasta, u.ultimo_ingreso, u.creado_en,
                      coalesce(string_agg(ur.rol, ',' ORDER BY ur.rol), '') AS roles
               FROM usuario u LEFT JOIN usuario_rol ur ON ur.usuario_id = u.id
               GROUP BY u.id ORDER BY u.nombre""").fetchall()
    ahora = _ahora()
    for f in filas:
        f["roles"] = [r for r in f["roles"].split(",") if r]
        f["bloqueado"] = f["bloqueado_hasta"] is not None and f["bloqueado_hasta"] > ahora
        f["es_yo"] = str(f["id"]) == sesion.usuario_id
    return filas


def _validar_roles(roles: list[str]) -> list[str]:
    roles = sorted({r for r in roles if r in ROLES_VALIDOS})
    if not roles:
        raise ErrorValidacion(["Elige al menos un rol."])
    return roles


def crear_usuario(sesion: Sesion, nombre: str, correo_: str, roles: list[str], ip: str | None = None) -> str:
    """Crea un usuario con una clave temporal que deberá cambiar al primer ingreso. Devuelve esa clave."""
    nombre = (nombre or "").strip()
    correo_ = _normalizar_correo(correo_)
    errores = []
    if len(nombre) < 3:
        errores.append("Escribe el nombre y apellido.")
    if "@" not in correo_ or "." not in correo_.split("@")[-1]:
        errores.append("El correo no es válido.")
    if errores:
        raise ErrorValidacion(errores)
    roles = _validar_roles(roles)
    temporal = claves.clave_temporal()
    try:
        with conexion(sesion.empresa_id) as con:
            nuevo = con.execute(
                """INSERT INTO usuario (empresa_id, nombre, correo, clave_cifrada, debe_cambiar_clave)
                   VALUES (%s::uuid, %s, %s, %s, true) RETURNING id""",
                (sesion.empresa_id, nombre, correo_, claves.cifrar_clave(temporal))).fetchone()["id"]
            for rol in roles:
                con.execute("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, %s, %s::uuid)",
                            (_id(nuevo), rol, sesion.empresa_id))
            correo.enviar(con, correo_, "Te dieron acceso a ReciboVE",
                          f"Hola {nombre}:\n\n{sesion.usuario['nombre']} te dio acceso al portal de "
                          f"{sesion.empresa['razon_social']}.\n\nEntra en {conf.URL_BASE}/ingresar con tu correo y esta "
                          f"contraseña temporal: {temporal}\nEl sistema te pedirá cambiarla en tu primer ingreso.")
            _evento(con, sesion.empresa_id, nuevo, "usuario_creado", correo_, ip, None,
                    roles=roles, por=sesion.usuario["correo"])
    except psycopg.errors.UniqueViolation:
        raise ErrorValidacion(["Ese correo ya tiene una cuenta en la plataforma."])
    return temporal


def _usuario_de_mi_empresa(con, usuario_id: str) -> dict:
    try:
        u = con.execute("SELECT id, nombre, correo, activo FROM usuario WHERE id = %s::uuid", (usuario_id,)).fetchone()
    except psycopg.Error:
        u = None
    if u is None:   # no existe o es de otra empresa (la RLS lo oculta)
        raise ErrorAcceso("Usuario no encontrado.")
    return u


def cambiar_roles(sesion: Sesion, usuario_id: str, roles: list[str], ip: str | None = None) -> None:
    roles = _validar_roles(roles)
    if usuario_id == sesion.usuario_id and "admin" not in roles:
        raise ErrorAcceso("No puedes quitarte el rol de administrador a ti mismo.")
    with conexion(sesion.empresa_id) as con:
        u = _usuario_de_mi_empresa(con, usuario_id)
        con.execute("DELETE FROM usuario_rol WHERE usuario_id = %s::uuid", (usuario_id,))
        for rol in roles:
            con.execute("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, %s, %s::uuid)",
                        (usuario_id, rol, sesion.empresa_id))
        _evento(con, sesion.empresa_id, usuario_id, "roles_cambiados", u["correo"], ip, None,
                roles=roles, por=sesion.usuario["correo"])


def desbloquear(sesion: Sesion, usuario_id: str, ip: str | None = None) -> None:
    with conexion(sesion.empresa_id) as con:
        u = _usuario_de_mi_empresa(con, usuario_id)
        con.execute("UPDATE usuario SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id = %s::uuid", (usuario_id,))
        _evento(con, sesion.empresa_id, usuario_id, "cuenta_desbloqueada", u["correo"], ip, None,
                por=sesion.usuario["correo"])


def cambiar_estado(sesion: Sesion, usuario_id: str, activo: bool, ip: str | None = None) -> None:
    """Activa o desactiva un usuario. Desactivarlo cierra todas sus sesiones al instante."""
    if usuario_id == sesion.usuario_id:
        raise ErrorAcceso("No puedes desactivar tu propio usuario.")
    with conexion(sesion.empresa_id) as con:
        u = _usuario_de_mi_empresa(con, usuario_id)
        con.execute("UPDATE usuario SET activo = %s WHERE id = %s::uuid", (activo, usuario_id))
        if not activo:
            con.execute("""UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'usuario_desactivado'
                           WHERE usuario_id = %s::uuid AND cerrada_en IS NULL""", (usuario_id,))
        _evento(con, sesion.empresa_id, usuario_id, "usuario_activado" if activo else "usuario_desactivado",
                u["correo"], ip, None, por=sesion.usuario["correo"])


def eventos_recientes(sesion: Sesion, limite: int = 100) -> list[dict]:
    with conexion(sesion.empresa_id) as con:
        return con.execute(
            """SELECT e.evento, e.correo, e.ip, e.detalle, e.creado_en, u.nombre
               FROM evento_acceso e LEFT JOIN usuario u ON u.id = e.usuario_id
               ORDER BY e.creado_en DESC, e.id DESC LIMIT %s::int""", (limite,)).fetchall()
