"""Pantallas del módulo de acceso.

Cada función recibe la petición, lee el formulario (con verificación CSRF), llama al servicio
y muestra una plantilla o redirige. La lógica vive en `servicio.py`.
"""
from __future__ import annotations

from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from ..nucleo import configuracion as conf
from ..nucleo.bd import conexion
from ..nucleo.web import SEGURA, ip_cliente, leer_formulario, mostrar, navegador, prohibido, redirigir
from . import dos_pasos, plataforma, servicio, verificacion
from .permisos import COOKIE_INGRESO, COOKIE_SESION, poner_cookie_sesion, requiere_permiso, requiere_sesion
from .servicio import ROLES_VALIDOS, TIPOS_DOCUMENTO, ErrorAcceso, ErrorValidacion, NuevaSesion

NOMBRES_ROLES = {"superadmin": "Superadministrador", "admin": "Administrador", "analista": "Analista de nómina",
                 "firmante": "Firmante autorizado", "trabajador": "Trabajador", "operador": "Operador de la plataforma"}


# ------------------------------------------------------------------ ingreso
async def ingresar(request: Request):
    """Pantalla /ingresar: correo y contraseña (paso 1)."""
    if request.method == "GET":
        if servicio.validar_sesion(request.cookies.get(COOKIE_SESION)):
            return redirigir("/inicio")
        return mostrar(request, "acceso/ingresar.html", {"correo": ""})
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    try:
        pendiente = servicio.iniciar_ingreso(datos.get("correo"), datos.get("clave"), ip_cliente(request),
                                             navegador(request))
    except ErrorAcceso as e:
        return mostrar(request, "acceso/ingresar.html", {"correo": (datos.get("correo") or "")[:254]},
                       estado=429 if e.mensaje == servicio.MENSAJE_IP else 401, avisos=[("error", e.mensaje)])
    if isinstance(pendiente, NuevaSesion):     # trabajador sin correo ni autenticador: sin segundo paso
        r = redirigir("/cuenta/clave" if pendiente.debe_cambiar_clave else "/inicio")
        poner_cookie_sesion(r, pendiente.token)
        return r
    r = redirigir("/ingresar/codigo")
    r.set_cookie(COOKIE_INGRESO, pendiente.ficha, max_age=conf.MINUTOS_CODIGO_OTP * 60, httponly=True,
                 samesite="strict", secure=SEGURA)
    # El correo oculto y (solo en demostración) el código viajan en cookies de corta vida para mostrarlos
    r.set_cookie("ingreso_destino", pendiente.destino, max_age=conf.MINUTOS_CODIGO_OTP * 60, httponly=True,
                 samesite="strict", secure=SEGURA)
    r.set_cookie("ingreso_metodo", pendiente.metodo, max_age=conf.MINUTOS_CODIGO_OTP * 60, httponly=True,
                 samesite="strict", secure=SEGURA)
    if pendiente.codigo_demo:
        r.set_cookie("ingreso_demo", pendiente.codigo_demo, max_age=conf.MINUTOS_CODIGO_OTP * 60, httponly=True,
                     samesite="strict")
    return r


def _limpiar_ingreso(respuesta) -> None:
    for c in (COOKIE_INGRESO, "ingreso_destino", "ingreso_demo", "ingreso_metodo"):
        respuesta.delete_cookie(c)


async def ingresar_codigo(request: Request):
    """Pantalla /ingresar/codigo: código de 6 dígitos enviado al correo (paso 2)."""
    if not request.cookies.get(COOKIE_INGRESO):
        return redirigir("/ingresar")
    contexto = {"destino": request.cookies.get("ingreso_destino", "tu correo"),
                "metodo": request.cookies.get("ingreso_metodo", "correo"),
                "codigo_demo": request.cookies.get("ingreso_demo") if conf.MODO_DEMO else None}
    if request.method == "GET":
        return mostrar(request, "acceso/codigo.html", contexto)
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    try:
        nueva = servicio.completar_ingreso(request.cookies.get(COOKIE_INGRESO), datos.get("codigo") or "",
                                           ip_cliente(request), navegador(request))
    except ErrorAcceso as e:
        if e.reiniciar:
            r = redirigir("/ingresar", [("error", e.mensaje)])
            _limpiar_ingreso(r)
            return r
        return mostrar(request, "acceso/codigo.html", contexto, estado=401, avisos=[("error", e.mensaje)])
    r = redirigir("/cuenta/clave" if nueva.debe_cambiar_clave else "/inicio")
    _limpiar_ingreso(r)
    poner_cookie_sesion(r, nueva.token)
    return r


@requiere_sesion()
async def salir(request: Request):
    """Cierra la sesión en el servidor y borra la cookie. Solo por POST (un enlace no puede cerrar tu sesión)."""
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    servicio.cerrar_sesion(request.state.sesion, ip_cliente(request), navegador(request))
    r = redirigir("/ingresar", [("ok", "Cerraste tu sesión.")])
    r.delete_cookie(COOKIE_SESION, path="/")
    return r


# ------------------------------------------------------------------ recuperación de clave
async def olvide_clave(request: Request):
    """Pantalla /clave/olvide: pide el correo y envía un enlace de un solo uso."""
    if request.method == "GET":
        return mostrar(request, "acceso/olvide.html")
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    servicio.solicitar_recuperacion(datos.get("correo"), ip_cliente(request), navegador(request))
    # Siempre la misma respuesta, exista o no el correo
    return mostrar(request, "acceso/olvide_enviado.html")


async def restablecer_clave(request: Request):
    """Pantalla /clave/restablecer?t=…: crea la contraseña nueva desde el enlace del correo."""
    if request.method == "GET":
        token = request.query_params.get("t")
        if not servicio.enlace_valido(token):
            return mostrar(request, "acceso/enlace_invalido.html", estado=400)
        return mostrar(request, "acceso/restablecer.html", {"token": token})
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    token = datos.get("token")
    try:
        servicio.restablecer_clave(token, datos.get("nueva"), datos.get("confirmacion"), ip_cliente(request),
                                   navegador(request))
    except ErrorValidacion as e:
        return mostrar(request, "acceso/restablecer.html", {"token": token}, estado=400,
                       avisos=[("error", x) for x in e.errores])
    except ErrorAcceso:
        return mostrar(request, "acceso/enlace_invalido.html", estado=400)
    r = redirigir("/ingresar", [("ok", "Listo. Ya puedes ingresar con tu contraseña nueva.")])
    r.delete_cookie(COOKIE_SESION, path="/")
    return r


# ------------------------------------------------------------------ mi cuenta
@requiere_sesion()
async def inicio(request: Request):
    """Pantalla /inicio: primera pantalla tras ingresar. Los próximos módulos colgarán de aquí."""
    return mostrar(request, "acceso/inicio.html")


@requiere_sesion()
async def cuenta(request: Request):
    """Pantalla /cuenta: mis datos, mis roles y mis sesiones abiertas."""
    s = request.state.sesion
    return mostrar(request, "acceso/cuenta.html", {"sesiones": servicio.sesiones_activas(s),
                                                   "nombres_roles": NOMBRES_ROLES, "dos_pasos": dos_pasos.estado(s),
                                                   "tipos": TIPOS_DOCUMENTO})


@requiere_sesion()
async def cambiar_clave(request: Request):
    """Pantalla /cuenta/clave: cambio de contraseña (obligatorio si la clave es temporal)."""
    s = request.state.sesion
    if request.method == "GET":
        return mostrar(request, "acceso/cambiar_clave.html")
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    try:
        servicio.cambiar_clave(s, datos.get("actual"), datos.get("nueva"), datos.get("confirmacion"),
                               ip_cliente(request), navegador(request))
    except ErrorValidacion as e:
        return mostrar(request, "acceso/cambiar_clave.html", estado=400, avisos=[("error", x) for x in e.errores])
    return redirigir("/cuenta", [("ok", "Tu contraseña cambió. Cerramos tus otras sesiones por seguridad.")])


@requiere_sesion()
async def cerrar_otras(request: Request):
    """Cierra todas mis sesiones menos la actual (por ejemplo, si olvidé cerrar en otra computadora)."""
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    n = servicio.cerrar_otras_sesiones(request.state.sesion, ip_cliente(request), navegador(request))
    return redirigir("/cuenta", [("ok", f"Cerramos {n} sesión(es) en otros dispositivos.")])


# ------------------------------------------------------------------ administración de usuarios
@requiere_permiso("usuarios.gestionar")
async def usuarios(request: Request):
    """Pantalla /admin/usuarios: lista (GET) y creación de un usuario con clave temporal (POST)."""
    s = request.state.sesion
    avisos = []
    if request.method == "POST":
        datos = await leer_formulario(request)
        if datos is None:
            return prohibido()
        try:
            temporal = servicio.crear_usuario(s, datos.get("nombre"), datos.get("correo"), datos.getlist("roles"),
                                              ip_cliente(request), datos.get("tipo_documento"), datos.get("documento"))
            if datos.get("correo"):
                texto = f"Usuario creado. Le enviamos un correo a {datos.get('correo')} con su contraseña temporal."
            else:
                texto = f"Usuario creado. Entrégale de forma segura su contraseña temporal: {temporal}"
            if conf.MODO_DEMO and datos.get("correo"):
                texto += f" (Demostración: la contraseña temporal es {temporal})"
            return redirigir("/admin/usuarios", [("ok", texto)])
        except ErrorValidacion as e:
            avisos = [("error", x) for x in e.errores]
        except ErrorAcceso as e:
            avisos = [("error", e.mensaje)]
    asignables = servicio.roles_asignables(s)
    return mostrar(request, "acceso/usuarios.html", {"lista": servicio.listar_usuarios(s),
                                                     "roles": {k: NOMBRES_ROLES[k] for k in ROLES_VALIDOS},
                                                     "asignables": asignables, "tipos": TIPOS_DOCUMENTO},
                   estado=400 if avisos else 200, avisos=avisos)


@requiere_permiso("usuarios.gestionar")
async def usuario_accion(request: Request):
    """Acciones sobre un usuario: desbloquear, activar, desactivar, roles, restablecer 2FA o clave temporal."""
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    s = request.state.sesion
    usuario_id, accion = request.path_params["id"], request.path_params["accion"]
    try:
        if accion == "desbloquear":
            servicio.desbloquear(s, usuario_id, ip_cliente(request))
            texto = "Cuenta desbloqueada."
        elif accion in ("activar", "desactivar"):
            servicio.cambiar_estado(s, usuario_id, accion == "activar", ip_cliente(request))
            texto = "Usuario activado." if accion == "activar" else "Usuario desactivado y sus sesiones cerradas."
        elif accion == "roles":
            servicio.cambiar_roles(s, usuario_id, datos.getlist("roles"), ip_cliente(request))
            texto = "Roles actualizados."
        elif accion == "restablecer-2fa":
            dos_pasos.restablecer(s, usuario_id, ip_cliente(request))
            texto = "Verificación en dos pasos restablecida. En su próximo ingreso podrá activar un autenticador nuevo."
        elif accion == "clave-temporal":
            temporal = servicio.asignar_clave_temporal(s, usuario_id, ip_cliente(request))
            texto = f"Contraseña temporal asignada: {temporal} — entrégala de forma segura; deberá cambiarla al ingresar."
        else:
            return PlainTextResponse("Acción desconocida", status_code=404)
    except ErrorAcceso as e:
        return redirigir("/admin/usuarios", [("error", e.mensaje)])
    return redirigir("/admin/usuarios", [("ok", texto)])


NOMBRES_EVENTOS = {
    "ingreso_exitoso": "Ingresó", "clave_correcta": "Contraseña correcta, código enviado",
    "ingreso_fallido": "Intento fallido", "ingreso_bloqueado": "Intento con la cuenta bloqueada",
    "ingreso_rechazado": "Intento con usuario inactivo", "cuenta_bloqueada": "Cuenta bloqueada",
    "codigo_incorrecto": "Código incorrecto", "salida": "Cerró sesión", "clave_cambiada": "Cambió su contraseña",
    "cambio_clave_rechazado": "Cambio de contraseña rechazado", "recuperacion_solicitada": "Pidió recuperar su contraseña",
    "recuperacion_limitada": "Recuperación limitada (demasiados pedidos)", "clave_restablecida": "Restableció su contraseña",
    "usuario_creado": "Usuario creado", "roles_cambiados": "Roles cambiados", "cuenta_desbloqueada": "Cuenta desbloqueada",
    "usuario_activado": "Usuario activado", "usuario_desactivado": "Usuario desactivado",
    "otras_sesiones_cerradas": "Cerró sus otras sesiones", "ip_limitada": "Conexión frenada por demasiados intentos",
    "correo_verificado": "Verificó su correo", "verificacion_enviada": "Pidió verificar su correo",
    "totp_activado": "Activó la verificación en dos pasos", "totp_desactivado": "Desactivó la verificación en dos pasos",
    "totp_activacion_fallida": "Código incorrecto al activar el autenticador",
    "totp_restablecido": "Le restablecieron la verificación en dos pasos",
    "codigo_recuperacion_usado": "Ingresó con un código de recuperación",
    "codigos_recuperacion_regenerados": "Generó nuevos códigos de recuperación",
    "clave_temporal_asignada": "Le asignaron una contraseña temporal",
    "empresa_creada": "Empresa creada", "empresa_suspendida": "Empresa suspendida", "empresa_reactivada": "Empresa reactivada",
}


@requiere_permiso("bitacora.ver")
async def actividad(request: Request):
    """Pantalla /admin/actividad: bitácora de accesos de la empresa."""
    return mostrar(request, "acceso/actividad.html", {"eventos": servicio.eventos_recientes(request.state.sesion),
                                                      "nombres": NOMBRES_EVENTOS})


# ------------------------------------------------------------------ verificación en dos pasos
@requiere_sesion()
async def dos_pasos_pantalla(request: Request):
    """/cuenta/2fa: estado; POST empieza la activación y muestra el QR."""
    s = request.state.sesion
    if request.method == "POST":
        datos = await leer_formulario(request)
        if datos is None:
            return prohibido()
        try:
            act = dos_pasos.preparar(s)
        except ErrorAcceso as e:
            return redirigir("/cuenta/2fa", [("error", e.mensaje)])
        return mostrar(request, "acceso/dos_pasos.html", {"estado": dos_pasos.estado(s), "activacion": act})
    return mostrar(request, "acceso/dos_pasos.html", {"estado": dos_pasos.estado(s),
                                                      "activacion": None if s.totp_activo else dos_pasos.pendiente(s)})


@requiere_sesion()
async def dos_pasos_activar(request: Request):
    s = request.state.sesion
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    try:
        codigos = dos_pasos.activar(s, datos.get("codigo") or "", ip_cliente(request), navegador(request))
    except ErrorAcceso as e:
        return mostrar(request, "acceso/dos_pasos.html", {"estado": dos_pasos.estado(s), "activacion": dos_pasos.pendiente(s)},
                       estado=400, avisos=[("error", e.mensaje)])
    return mostrar(request, "acceso/codigos_recuperacion.html", {"codigos": codigos, "nuevo": True})


@requiere_sesion()
async def dos_pasos_codigos(request: Request):
    s = request.state.sesion
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    try:
        codigos = dos_pasos.regenerar_codigos(s, datos.get("codigo") or "", ip_cliente(request), navegador(request))
    except ErrorAcceso as e:
        return redirigir("/cuenta/2fa", [("error", e.mensaje)])
    return mostrar(request, "acceso/codigos_recuperacion.html", {"codigos": codigos, "nuevo": False})


@requiere_sesion()
async def dos_pasos_desactivar(request: Request):
    s = request.state.sesion
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    try:
        dos_pasos.desactivar(s, datos.get("clave"), datos.get("codigo") or "", ip_cliente(request), navegador(request))
    except ErrorAcceso as e:
        return redirigir("/cuenta/2fa", [("error", e.mensaje)])
    return redirigir("/cuenta/2fa", [("ok", "Desactivaste la verificación en dos pasos.")])


# ------------------------------------------------------------------ verificación del correo
@requiere_sesion()
async def correo_enviar_verificacion(request: Request):
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    try:
        verificacion.enviar_enlace(request.state.sesion, ip_cliente(request))
    except ErrorAcceso as e:
        return redirigir("/cuenta", [("error", e.mensaje)])
    return redirigir("/cuenta", [("ok", "Te enviamos un enlace para verificar tu correo.")])


async def correo_verificar(request: Request):
    """/correo/verificar?t=…: enlace del correo. No exige sesión (se puede abrir en el teléfono)."""
    ok = verificacion.verificar(request.query_params.get("t"), ip_cliente(request), navegador(request))
    return mostrar(request, "acceso/correo_verificado.html", {"ok": ok}, estado=200 if ok else 400)


# ------------------------------------------------------------------ plataforma (operador)
@requiere_permiso("plataforma.empresas")
async def plataforma_empresas(request: Request):
    s = request.state.sesion
    avisos = []
    if request.method == "POST":
        datos = await leer_formulario(request)
        if datos is None:
            return prohibido()
        try:
            temporal = plataforma.crear_empresa(s, datos.get("rif"), datos.get("razon"), datos.get("nombre"), datos.get("correo"))
            texto = f"Empresa creada. Enviamos al Superadministrador ({datos.get('correo')}) su contraseña temporal."
            if conf.MODO_DEMO:
                texto += f" (Demostración: {temporal})"
            return redirigir("/plataforma/empresas", [("ok", texto)])
        except ErrorValidacion as e:
            avisos = [("error", x) for x in e.errores]
        except ErrorAcceso as e:
            avisos = [("error", e.mensaje)]
    return mostrar(request, "acceso/plataforma.html", {"empresas": plataforma.listar_empresas(s)},
                   estado=400 if avisos else 200, avisos=avisos)


@requiere_permiso("plataforma.empresas")
async def plataforma_empresa_accion(request: Request):
    datos = await leer_formulario(request)
    if datos is None:
        return prohibido()
    accion = request.path_params["accion"]
    if accion not in ("suspender", "reactivar"):
        return PlainTextResponse("Acción desconocida", status_code=404)
    try:
        plataforma.cambiar_estado_empresa(request.state.sesion, request.path_params["id"], accion == "reactivar")
    except ErrorAcceso as e:
        return redirigir("/plataforma/empresas", [("error", e.mensaje)])
    return redirigir("/plataforma/empresas", [("ok", "Empresa reactivada." if accion == "reactivar"
                                               else "Empresa suspendida y sus sesiones cerradas.")])


# ------------------------------------------------------------------ demostración
async def correos_demo(request: Request):
    """Solo en modo demostración: los correos que en producción saldrían por SMTP."""
    if not conf.MODO_DEMO:
        return PlainTextResponse("No disponible", status_code=404)
    with conexion() as con:
        correos = con.execute("SELECT * FROM correo_saliente ORDER BY id DESC LIMIT 50").fetchall()
    return mostrar(request, "acceso/correos_demo.html", {"correos": correos})


async def raiz(request: Request):
    return redirigir("/inicio" if servicio.validar_sesion(request.cookies.get(COOKIE_SESION)) else "/ingresar")


rutas = [
    Route("/", raiz),
    Route("/ingresar", ingresar, methods=["GET", "POST"]),
    Route("/ingresar/codigo", ingresar_codigo, methods=["GET", "POST"]),
    Route("/salir", salir, methods=["POST"]),
    Route("/clave/olvide", olvide_clave, methods=["GET", "POST"]),
    Route("/clave/restablecer", restablecer_clave, methods=["GET", "POST"]),
    Route("/inicio", inicio),
    Route("/cuenta", cuenta),
    Route("/cuenta/clave", cambiar_clave, methods=["GET", "POST"]),
    Route("/cuenta/sesiones/cerrar-otras", cerrar_otras, methods=["POST"]),
    Route("/cuenta/2fa", dos_pasos_pantalla, methods=["GET", "POST"]),
    Route("/cuenta/2fa/activar", dos_pasos_activar, methods=["POST"]),
    Route("/cuenta/2fa/codigos", dos_pasos_codigos, methods=["POST"]),
    Route("/cuenta/2fa/desactivar", dos_pasos_desactivar, methods=["POST"]),
    Route("/cuenta/correo/verificar", correo_enviar_verificacion, methods=["POST"]),
    Route("/correo/verificar", correo_verificar),
    Route("/plataforma/empresas", plataforma_empresas, methods=["GET", "POST"]),
    Route("/plataforma/empresas/{id}/{accion}", plataforma_empresa_accion, methods=["POST"]),
    Route("/admin/usuarios", usuarios, methods=["GET", "POST"]),
    Route("/admin/usuarios/{id}/{accion}", usuario_accion, methods=["POST"]),
    Route("/admin/actividad", actividad),
    Route("/demo/correos", correos_demo),
]

__all__ = ["rutas", "ROLES_VALIDOS"]
