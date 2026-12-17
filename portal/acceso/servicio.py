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
from . import claves, correo, fichas, totp

# Roles que se pueden asignar dentro de una empresa (el de operador solo existe en la plataforma)
ROLES_VALIDOS = ("superadmin", "admin", "analista", "firmante", "trabajador")
ROLES_ADMINISTRATIVOS = {"superadmin", "admin"}   # asignarlos o tocar a quien los tiene exige usuarios.roles_admin
TIPOS_DOCUMENTO = {"cedula": "Cédula", "pasaporte": "Pasaporte", "carne_extranjeria": "Carné de extranjería", "dni": "DNI"}

MENSAJE_GENERICO = ("Los datos de acceso no son correctos. Si fallas 5 veces seguidas, la cuenta se bloquea "
                    f"{conf.MINUTOS_BLOQUEO} minutos.")
MENSAJE_IP = "Hubo demasiados intentos desde esta conexión. Espera 15 minutos e inténtalo de nuevo."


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
    destino: str             # correo oculto (m***z@empresa.com) o "tu aplicación autenticadora"
    codigo_demo: str | None  # solo en modo demostración y con código por correo
    metodo: str = "correo"   # "correo" o "totp"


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
    permisos: set[str] = field(default_factory=set)
    requiere_totp: bool = False       # algún rol del usuario exige autenticador

    @property
    def totp_activo(self) -> bool:
        return self.usuario.get("totp_activado_en") is not None

    @property
    def debe_activar_totp(self) -> bool:
        """Superadmin, admin y operador no pueden usar el portal hasta activar el autenticador."""
        return self.requiere_totp and not self.totp_activo

    def puede(self, *permisos: str) -> bool:
        return bool(self.permisos & set(permisos))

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


def normalizar_documento(valor: str | None) -> str:
    """V-12.345.678 → V12345678 (solo letras y números, en mayúsculas)."""
    return "".join(c for c in (valor or "").upper() if c.isalnum())[:15]


# ---------------------------------------------------------------------------------- límite por IP
def _ip_limitada(con, ip: str | None, tipo: str, maximo: int, minutos: int) -> bool:
    return con.execute("SELECT acceso_intentos_ip(%s, %s, %s::int) AS n", (ip, tipo, minutos)).fetchone()["n"] >= maximo


def _registrar_intento_ip(con, ip: str | None, tipo: str) -> None:
    con.execute("SELECT acceso_registrar_intento_ip(%s, %s)", (ip, tipo))


# ---------------------------------------------------------------------------------- ingreso
def iniciar_ingreso(identificador: str, clave: str, ip: str | None = None,
                    navegador: str | None = None) -> IngresoPendiente | NuevaSesion:
    """Paso 1: correo (personal) o número de documento (trabajadores) y contraseña.

    Si son correctos:
      * con autenticador activado → pide el código TOTP (no se envía nada);
      * sin autenticador y con correo → envía un código de 6 dígitos al correo;
      * sin autenticador ni correo (trabajador) → abre la sesión directamente.
    """
    identificador = (identificador or "").strip()[:254]
    clave = clave or ""
    with conexion() as con:
        if _ip_limitada(con, ip, "ingreso", conf.MAX_INTENTOS_IP, 15):
            _evento(con, None, None, "ip_limitada", identificador, ip, navegador, paso="ingreso")
            limitada = True
        else:
            limitada = False
            u = con.execute("SELECT * FROM acceso_buscar_por_identificador(%s)", (identificador,)).fetchone()
            if u is None:
                claves.verificar_clave(clave, claves.CLAVE_FALSA)   # misma demora que con una cuenta real
                _registrar_intento_ip(con, ip, "ingreso")
                _evento(con, None, None, "ingreso_fallido", identificador, ip, navegador, motivo="cuenta_desconocida")
    if limitada:
        raise ErrorAcceso(MENSAJE_IP)
    if u is None:
        raise ErrorAcceso(MENSAJE_GENERICO)

    clave_ok = claves.verificar_clave(clave, u["clave_cifrada"])
    bloqueado = u["bloqueado_hasta"] is not None and u["bloqueado_hasta"] > _ahora()
    ident = u["correo"] or identificador
    error, resultado = None, None
    with conexion(u["empresa_id"]) as con:
        if bloqueado:
            _evento(con, u["empresa_id"], u["usuario_id"], "ingreso_bloqueado", ident, ip, navegador,
                    hasta=u["bloqueado_hasta"])
            error = ErrorAcceso(MENSAJE_GENERICO)
        elif not u["activo"] or not u["empresa_activa"]:
            _evento(con, u["empresa_id"], u["usuario_id"], "ingreso_rechazado", ident, ip, navegador,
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
            _registrar_intento_ip(con, ip, "ingreso")
            _evento(con, u["empresa_id"], u["usuario_id"], "ingreso_fallido", ident, ip, navegador,
                    motivo="clave_incorrecta", intentos=r["intentos_fallidos"])
            if r["bloqueado_hasta"] is not None:
                _evento(con, u["empresa_id"], u["usuario_id"], "cuenta_bloqueada", ident, ip, navegador,
                        hasta=r["bloqueado_hasta"])
            error = ErrorAcceso(MENSAJE_GENERICO)
        else:
            con.execute("UPDATE usuario SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id = %s::uuid",
                        (_id(u["usuario_id"]),))
            if claves.necesita_recifrar(u["clave_cifrada"]):   # scrypt antiguo → Argon2id, sin pedir nada a la persona
                con.execute("UPDATE usuario SET clave_cifrada = %s WHERE id = %s::uuid",
                            (claves.cifrar_clave(clave), _id(u["usuario_id"])))
            d = con.execute("SELECT totp_activado_en, debe_cambiar_clave FROM usuario WHERE id = %s::uuid",
                            (_id(u["usuario_id"]),)).fetchone()
            # Un solo ingreso pendiente por usuario: se anulan los anteriores
            con.execute("""UPDATE codigo_otp SET anulado_en = now()
                           WHERE usuario_id = %s::uuid AND proposito = 'ingreso' AND usado_en IS NULL AND anulado_en IS NULL""",
                        (_id(u["usuario_id"]),))
            if d["totp_activado_en"] is None and not u["correo"]:
                # Trabajador sin correo ni autenticador: solo contraseña (queda registrado)
                token = _crear_sesion(con, u["empresa_id"], u["usuario_id"], ip, navegador)
                con.execute("UPDATE usuario SET ultimo_ingreso = now() WHERE id = %s::uuid", (_id(u["usuario_id"]),))
                _evento(con, u["empresa_id"], u["usuario_id"], "ingreso_exitoso", ident, ip, navegador,
                        segundo_factor="ninguno")
                resultado = NuevaSesion(token, d["debe_cambiar_clave"])
            else:
                metodo = "totp" if d["totp_activado_en"] is not None else "correo"
                ficha, ficha_hash = fichas.nuevo_token()
                codigo = fichas.nuevo_codigo() if metodo == "correo" else None
                con.execute(
                    """INSERT INTO codigo_otp (empresa_id, usuario_id, proposito, ficha_hash, codigo_hash, expira_en, metodo)
                       VALUES (%s::uuid, %s::uuid, 'ingreso', %s, %s, now() + make_interval(mins => %s::int), %s)""",
                    (_id(u["empresa_id"]), _id(u["usuario_id"]), ficha_hash,
                     fichas.resumen_codigo(codigo) if codigo else None, conf.MINUTOS_CODIGO_OTP, metodo))
                if codigo:
                    correo.enviar(con, u["correo"], "Tu código de acceso",
                                  f"Hola {u['nombre']}:\n\nTu código de acceso es {codigo}. Vence en "
                                  f"{conf.MINUTOS_CODIGO_OTP} minutos.\n\n"
                                  "Si no intentaste entrar, cambia tu contraseña: alguien la conoce.")
                _evento(con, u["empresa_id"], u["usuario_id"], "clave_correcta", ident, ip, navegador, metodo=metodo)
                destino = fichas.ocultar_correo(u["correo"]) if metodo == "correo" else "tu aplicación autenticadora"
                resultado = IngresoPendiente(ficha, destino, codigo if conf.MODO_DEMO else None, metodo)
    if error:
        raise error
    return resultado


def completar_ingreso(ficha: str | None, codigo: str, ip: str | None = None, navegador: str | None = None) -> NuevaSesion:
    """Paso 2: código del correo, código de la aplicación autenticadora o un código de recuperación."""
    if not ficha:
        raise ErrorAcceso("Tu ingreso venció. Escribe de nuevo tus datos de acceso.", reiniciar=True)
    with conexion() as con:
        if _ip_limitada(con, ip, "codigo", conf.MAX_INTENTOS_IP, 15):
            _evento(con, None, None, "ip_limitada", None, ip, navegador, paso="codigo")
            p = "limitada"
        else:
            p = con.execute("SELECT * FROM acceso_pendiente_por_ficha(%s)", (fichas.resumen(ficha),)).fetchone()
    if p == "limitada":
        raise ErrorAcceso(MENSAJE_IP, reiniciar=True)
    if p is None or p["usado_en"] or p["anulado_en"] or p["expira_en"] <= _ahora():
        raise ErrorAcceso("El código venció o ya se usó. Escribe de nuevo tus datos de acceso.", reiniciar=True)

    error, resultado = None, None
    with conexion(p["empresa_id"]) as con:
        u = con.execute("""SELECT id, activo, debe_cambiar_clave, correo, nombre, correo_verificado_en,
                                  totp_secreto, totp_ultimo_paso FROM usuario WHERE id = %s::uuid""",
                        (_id(p["usuario_id"]),)).fetchone()
        segundo_factor = None
        if u is None or not u["activo"]:
            error = ErrorAcceso(MENSAJE_GENERICO, reiniciar=True)
        elif p["metodo"] == "correo":
            if fichas.codigo_correcto(codigo or "", p["codigo_hash"]):
                segundo_factor = "correo"
        elif totp.parece_recuperacion(codigo):
            usado = con.execute("""UPDATE codigo_recuperacion SET usado_en = now()
                                   WHERE usuario_id = %s::uuid AND codigo_hash = %s AND usado_en IS NULL RETURNING id""",
                                (_id(u["id"]), totp.resumen_recuperacion(codigo))).fetchone()
            if usado:
                segundo_factor = "recuperacion"
        elif u["totp_secreto"]:
            secreto = totp.descifrar_secreto(u["totp_secreto"], u["id"])
            paso = totp.verificar(secreto, codigo, u["totp_ultimo_paso"])
            # Anti-repetición atómica: si dos ingresos usan el mismo código a la vez, solo uno gana
            if paso is not None and con.execute(
                    """UPDATE usuario SET totp_ultimo_paso = %s WHERE id = %s::uuid
                       AND (totp_ultimo_paso IS NULL OR totp_ultimo_paso < %s) RETURNING id""",
                    (paso, _id(u["id"]), paso)).fetchone():
                segundo_factor = "totp"

        if error is None and segundo_factor is None:
            r = con.execute(
                """UPDATE codigo_otp SET intentos = intentos + 1,
                     anulado_en = CASE WHEN intentos + 1 >= %s::int THEN now() ELSE NULL END
                   WHERE id = %s::uuid RETURNING intentos""",
                (conf.MAX_INTENTOS_CODIGO, _id(p["otp_id"]))).fetchone()
            _registrar_intento_ip(con, ip, "codigo")
            _evento(con, p["empresa_id"], p["usuario_id"], "codigo_incorrecto", u["correo"], ip, navegador,
                    intentos=r["intentos"], metodo=p["metodo"])
            restantes = conf.MAX_INTENTOS_CODIGO - r["intentos"]
            if restantes <= 0:
                error = ErrorAcceso("Superaste los intentos permitidos. Escribe de nuevo tus datos de acceso.",
                                    reiniciar=True)
            else:
                error = ErrorAcceso(f"Código incorrecto. Te queda{'n' if restantes > 1 else ''} {restantes} "
                                    f"intento{'s' if restantes > 1 else ''}.")
        elif error is None:
            usado = con.execute("UPDATE codigo_otp SET usado_en = now() WHERE id = %s::uuid AND usado_en IS NULL "
                                "AND anulado_en IS NULL RETURNING id", (_id(p["otp_id"]),)).fetchone()
            if usado is None:
                error = ErrorAcceso("El código ya se usó. Escribe de nuevo tus datos de acceso.", reiniciar=True)
            else:
                token = _crear_sesion(con, p["empresa_id"], p["usuario_id"], ip, navegador)
                con.execute("UPDATE usuario SET ultimo_ingreso = now() WHERE id = %s::uuid", (_id(p["usuario_id"]),))
                if segundo_factor == "correo" and u["correo_verificado_en"] is None:
                    # Recibir y escribir el código demuestra que el correo es suyo
                    con.execute("UPDATE usuario SET correo_verificado_en = now() WHERE id = %s::uuid", (_id(u["id"]),))
                    _evento(con, p["empresa_id"], p["usuario_id"], "correo_verificado", u["correo"], ip, navegador,
                            via="codigo_de_ingreso")
                if segundo_factor == "recuperacion":
                    quedan = con.execute("""SELECT count(*) AS n FROM codigo_recuperacion
                                            WHERE usuario_id = %s::uuid AND usado_en IS NULL""",
                                         (_id(u["id"]),)).fetchone()["n"]
                    _evento(con, p["empresa_id"], p["usuario_id"], "codigo_recuperacion_usado", u["correo"], ip,
                            navegador, quedan=quedan)
                    if u["correo"]:
                        correo.enviar(con, u["correo"], "Usaste un código de recuperación",
                                      f"Hola {u['nombre']}:\n\nIngresaste con un código de recuperación. Te quedan {quedan}.\n"
                                      "Si no fuiste tú, cambia tu contraseña y avisa al administrador de tu empresa.")
                _evento(con, p["empresa_id"], p["usuario_id"], "ingreso_exitoso", u["correo"], ip, navegador,
                        segundo_factor=segundo_factor)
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
                                  clave_cambiada_en, tipo_documento, documento, correo_verificado_en, totp_activado_en
                           FROM usuario WHERE id = %s::uuid""", (_id(s["usuario_id"]),)).fetchone()
        e = con.execute("SELECT id, rif, razon_social, activa, es_plataforma FROM empresa WHERE id = %s::uuid",
                        (_id(s["empresa_id"]),)).fetchone()
        if u is None or not u["activo"] or e is None or not e["activa"]:
            con.execute("UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'usuario_inactivo' WHERE id = %s::uuid",
                        (_id(s["sesion_id"]),))
            return None
        roles = {r["rol"] for r in con.execute("SELECT rol FROM usuario_rol WHERE usuario_id = %s::uuid",
                                               (_id(u["id"]),)).fetchall()}
        permisos = {r["permiso"] for r in con.execute("SELECT DISTINCT permiso FROM rol_permiso WHERE rol = ANY(%s)",
                                                      (list(roles),)).fetchall()}
        requiere = con.execute("SELECT coalesce(bool_or(requiere_totp), false) AS r FROM rol WHERE codigo = ANY(%s)",
                               (list(roles),)).fetchone()["r"]
        # Se actualiza la última actividad como máximo una vez por minuto
        if s["ultima_actividad"] < _ahora() - timedelta(minutes=1):
            con.execute("UPDATE sesion SET ultima_actividad = now() WHERE id = %s::uuid", (_id(s["sesion_id"]),))
    return Sesion(id=str(s["sesion_id"]), token=token, usuario=u, empresa=e, roles=roles, permisos=permisos,
                  requiere_totp=requiere)


def cerrar_sesion(sesion: Sesion, ip: str | None = None, navegador: str | None = None) -> None:
    with conexion(sesion.empresa_id) as con:
        con.execute("UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'salida' WHERE id = %s::uuid AND cerrada_en IS NULL",
                    (sesion.id,))
        _evento(con, sesion.empresa_id, sesion.usuario_id, "salida", sesion.usuario["correo"] or sesion.usuario["documento"],
                ip, navegador)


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
    errores += claves.errores_de_politica(nueva or "", sesion.usuario["correo"] or "", sesion.usuario["nombre"])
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


def solicitar_recuperacion(identificador: str, ip: str | None = None, navegador: str | None = None) -> None:
    """«Olvidé mi contraseña». Responde igual exista o no la cuenta, para no revelar quién tiene una.

    El enlace solo se envía a un correo **verificado**. Quien no tiene correo (algunos trabajadores)
    pide al administrador una contraseña temporal.
    """
    identificador = (identificador or "").strip()[:254]
    with conexion() as con:
        if _ip_limitada(con, ip, "recuperacion", conf.MAX_RECUPERACIONES_IP, 60):
            _evento(con, None, None, "ip_limitada", identificador, ip, navegador, paso="recuperacion")
            return
        _registrar_intento_ip(con, ip, "recuperacion")
        u = con.execute("SELECT * FROM acceso_buscar_por_identificador(%s)", (identificador,)).fetchone()
        if u is None or not u["activo"] or not u["empresa_activa"] or not u["correo"]:
            _evento(con, None, None, "recuperacion_solicitada", identificador, ip, navegador, motivo="cuenta_no_valida")
            return
    correo_ = u["correo"]
    with conexion(u["empresa_id"]) as con:
        verificado = con.execute("SELECT correo_verificado_en FROM usuario WHERE id = %s::uuid",
                                 (_id(u["usuario_id"]),)).fetchone()["correo_verificado_en"]
        if verificado is None:
            _evento(con, u["empresa_id"], u["usuario_id"], "recuperacion_solicitada", correo_, ip, navegador,
                    motivo="correo_sin_verificar")
            return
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
                      "Si no lo pediste, ignora este correo: tu contraseña no cambia.\n"
                      "Tu verificación en dos pasos se mantiene: la necesitarás para entrar.")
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
    errores += claves.errores_de_politica(nueva or "", u["correo"] or "", u["nombre"])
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
            """SELECT u.id, u.nombre, u.correo, u.tipo_documento, u.documento, u.activo, u.debe_cambiar_clave,
                      u.intentos_fallidos, u.bloqueado_hasta, u.ultimo_ingreso, u.creado_en, u.correo_verificado_en,
                      u.totp_activado_en, coalesce(string_agg(ur.rol, ',' ORDER BY ur.rol), '') AS roles
               FROM usuario u LEFT JOIN usuario_rol ur ON ur.usuario_id = u.id
               GROUP BY u.id ORDER BY u.nombre""").fetchall()
    ahora = _ahora()
    for f in filas:
        f["roles"] = [r for r in f["roles"].split(",") if r]
        f["bloqueado"] = f["bloqueado_hasta"] is not None and f["bloqueado_hasta"] > ahora
        f["es_yo"] = str(f["id"]) == sesion.usuario_id
        f["administrativo"] = bool(ROLES_ADMINISTRATIVOS & set(f["roles"]))
    return filas


def roles_asignables(sesion: Sesion) -> tuple[str, ...]:
    """Un administrador asigna roles operativos; solo quien tiene usuarios.roles_admin asigna superadmin y admin."""
    if sesion.puede("usuarios.roles_admin"):
        return ROLES_VALIDOS
    return tuple(r for r in ROLES_VALIDOS if r not in ROLES_ADMINISTRATIVOS)


def _validar_roles(roles: list[str], sesion: Sesion | None = None, previos: set[str] | None = None) -> list[str]:
    roles = sorted({r for r in roles if r in ROLES_VALIDOS})
    if not roles:
        raise ErrorValidacion(["Elige al menos un rol."])
    if sesion is not None and not sesion.puede("usuarios.roles_admin"):
        cambiados = (set(roles) ^ (previos or set())) & ROLES_ADMINISTRATIVOS
        if cambiados:
            raise ErrorAcceso("Solo un Superadministrador puede asignar o quitar los roles Superadministrador y Administrador.")
    return roles


def _superadmins_activos(con, excepto: str | None = None) -> int:
    return con.execute("""SELECT count(*) AS n FROM usuario u JOIN usuario_rol ur ON ur.usuario_id = u.id
                          WHERE ur.rol = 'superadmin' AND u.activo AND u.id <> coalesce(%s::uuid, '00000000-0000-0000-0000-000000000000')""",
                       (excepto,)).fetchone()["n"]


def crear_usuario(sesion: Sesion, nombre: str, correo_: str | None, roles: list[str], ip: str | None = None,
                  tipo_documento: str | None = None, documento: str | None = None) -> str:
    """Crea un usuario con una clave temporal que deberá cambiar al primer ingreso. Devuelve esa clave.

    Personal de la empresa: correo obligatorio. Trabajadores: número de documento obligatorio y correo opcional.
    """
    nombre = (nombre or "").strip()
    correo_ = _normalizar_correo(correo_) or None
    documento = normalizar_documento(documento) or None
    tipo_documento = (tipo_documento or "").strip() or None
    errores = []
    if len(nombre) < 3:
        errores.append("Escribe el nombre y apellido.")
    if correo_ and ("@" not in correo_ or "." not in correo_.split("@")[-1]):
        errores.append("El correo no es válido.")
    roles = _validar_roles(roles, sesion, set())
    solo_trabajador = set(roles) == {"trabajador"}
    if not correo_ and not solo_trabajador:
        errores.append("El correo es obligatorio para el personal de la empresa.")
    if "trabajador" in roles and not documento:
        errores.append("El número de documento es obligatorio para los trabajadores: con él inician sesión.")
    if documento and not (6 <= len(documento) <= 15):
        errores.append("El número de documento debe tener de 6 a 15 letras o números.")
    if documento and tipo_documento not in TIPOS_DOCUMENTO:
        errores.append("Elige el tipo de documento.")
    if errores:
        raise ErrorValidacion(errores)
    if not documento:
        tipo_documento = None
    temporal = claves.clave_temporal()
    try:
        with conexion(sesion.empresa_id) as con:
            nuevo = con.execute(
                """INSERT INTO usuario (empresa_id, nombre, correo, clave_cifrada, debe_cambiar_clave, tipo_documento, documento)
                   VALUES (%s::uuid, %s, %s, %s, true, %s, %s) RETURNING id""",
                (sesion.empresa_id, nombre, correo_, claves.cifrar_clave(temporal), tipo_documento, documento)).fetchone()["id"]
            for rol in roles:
                con.execute("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, %s, %s::uuid)",
                            (_id(nuevo), rol, sesion.empresa_id))
            if correo_:
                acceso = f"tu número de documento ({documento})" if solo_trabajador else "tu correo"
                correo.enviar(con, correo_, "Te dieron acceso a ReciboVE",
                              f"Hola {nombre}:\n\n{sesion.usuario['nombre']} te dio acceso al portal de "
                              f"{sesion.empresa['razon_social']}.\n\nEntra en {conf.URL_BASE}/ingresar con {acceso} y esta "
                              f"contraseña temporal: {temporal}\nEl sistema te pedirá cambiarla en tu primer ingreso.")
            _evento(con, sesion.empresa_id, nuevo, "usuario_creado", correo_ or documento, ip, None,
                    roles=roles, por=sesion.usuario["correo"])
    except psycopg.errors.UniqueViolation as e:
        if "documento" in str(e):
            raise ErrorValidacion(["Ese número de documento ya tiene una cuenta en la plataforma."])
        raise ErrorValidacion(["Ese correo ya tiene una cuenta en la plataforma."])
    return temporal


def _usuario_de_mi_empresa(con, usuario_id: str) -> dict:
    try:
        u = con.execute("""SELECT u.id, u.nombre, u.correo, u.documento, u.activo,
                                  coalesce(array_agg(ur.rol) FILTER (WHERE ur.rol IS NOT NULL), '{}') AS roles
                           FROM usuario u LEFT JOIN usuario_rol ur ON ur.usuario_id = u.id
                           WHERE u.id = %s::uuid GROUP BY u.id""", (usuario_id,)).fetchone()
    except psycopg.Error:
        u = None
    if u is None:   # no existe o es de otra empresa (la RLS lo oculta)
        raise ErrorAcceso("Usuario no encontrado.")
    u["roles"] = set(u["roles"])
    return u


def _exigir_rango(sesion: Sesion, u: dict) -> None:
    """Un administrador no puede modificar a un Superadministrador o a otro Administrador."""
    if u["roles"] & ROLES_ADMINISTRATIVOS and not sesion.puede("usuarios.roles_admin") and str(u["id"]) != sesion.usuario_id:
        raise ErrorAcceso("Solo un Superadministrador puede modificar a otros administradores.")


def cambiar_roles(sesion: Sesion, usuario_id: str, roles: list[str], ip: str | None = None) -> None:
    with conexion(sesion.empresa_id) as con:
        u = _usuario_de_mi_empresa(con, usuario_id)
        _exigir_rango(sesion, u)
        roles = _validar_roles(roles, sesion, u["roles"])
        if usuario_id == sesion.usuario_id and not ROLES_ADMINISTRATIVOS & set(roles):
            raise ErrorAcceso("No puedes quitarte el rol de administrador a ti mismo.")
        if "superadmin" in u["roles"] and "superadmin" not in roles and _superadmins_activos(con, usuario_id) == 0:
            raise ErrorAcceso("La empresa debe tener al menos un Superadministrador activo.")
        con.execute("DELETE FROM usuario_rol WHERE usuario_id = %s::uuid", (usuario_id,))
        for rol in roles:
            con.execute("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, %s, %s::uuid)",
                        (usuario_id, rol, sesion.empresa_id))
        _evento(con, sesion.empresa_id, usuario_id, "roles_cambiados", u["correo"] or u["documento"], ip, None,
                roles=roles, antes=sorted(u["roles"]), por=sesion.usuario["correo"])


def desbloquear(sesion: Sesion, usuario_id: str, ip: str | None = None) -> None:
    with conexion(sesion.empresa_id) as con:
        u = _usuario_de_mi_empresa(con, usuario_id)
        _exigir_rango(sesion, u)
        con.execute("UPDATE usuario SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id = %s::uuid", (usuario_id,))
        _evento(con, sesion.empresa_id, usuario_id, "cuenta_desbloqueada", u["correo"] or u["documento"], ip, None,
                por=sesion.usuario["correo"])


def cambiar_estado(sesion: Sesion, usuario_id: str, activo: bool, ip: str | None = None) -> None:
    """Activa o desactiva un usuario. Desactivarlo cierra todas sus sesiones al instante."""
    if usuario_id == sesion.usuario_id:
        raise ErrorAcceso("No puedes desactivar tu propio usuario.")
    with conexion(sesion.empresa_id) as con:
        u = _usuario_de_mi_empresa(con, usuario_id)
        _exigir_rango(sesion, u)
        if not activo and "superadmin" in u["roles"] and _superadmins_activos(con, usuario_id) == 0:
            raise ErrorAcceso("La empresa debe tener al menos un Superadministrador activo.")
        con.execute("UPDATE usuario SET activo = %s WHERE id = %s::uuid", (activo, usuario_id))
        if not activo:
            con.execute("""UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'usuario_desactivado'
                           WHERE usuario_id = %s::uuid AND cerrada_en IS NULL""", (usuario_id,))
        _evento(con, sesion.empresa_id, usuario_id, "usuario_activado" if activo else "usuario_desactivado",
                u["correo"] or u["documento"], ip, None, por=sesion.usuario["correo"])


def asignar_clave_temporal(sesion: Sesion, usuario_id: str, ip: str | None = None) -> str:
    """Para quien olvidó su clave y no tiene correo verificado (p. ej. un trabajador). Cierra sus sesiones."""
    if usuario_id == sesion.usuario_id:
        raise ErrorAcceso("Para tu propia cuenta usa «Cambiar contraseña».")
    temporal = claves.clave_temporal()
    with conexion(sesion.empresa_id) as con:
        u = _usuario_de_mi_empresa(con, usuario_id)
        _exigir_rango(sesion, u)
        con.execute("""UPDATE usuario SET clave_cifrada = %s, debe_cambiar_clave = true, intentos_fallidos = 0,
                         bloqueado_hasta = NULL, clave_cambiada_en = now() WHERE id = %s::uuid""",
                    (claves.cifrar_clave(temporal), usuario_id))
        con.execute("""UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'clave_temporal_asignada'
                       WHERE usuario_id = %s::uuid AND cerrada_en IS NULL""", (usuario_id,))
        _evento(con, sesion.empresa_id, usuario_id, "clave_temporal_asignada", u["correo"] or u["documento"], ip, None,
                por=sesion.usuario["correo"])
    return temporal


def eventos_recientes(sesion: Sesion, limite: int = 100) -> list[dict]:
    with conexion(sesion.empresa_id) as con:
        return con.execute(
            """SELECT e.evento, coalesce(e.correo, u.documento) AS correo, e.ip, e.detalle, e.creado_en, u.nombre
               FROM evento_acceso e LEFT JOIN usuario u ON u.id = e.usuario_id
               ORDER BY e.creado_en DESC, e.id DESC LIMIT %s::int""", (limite,)).fetchall()
