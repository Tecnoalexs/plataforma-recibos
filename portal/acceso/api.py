"""API JSON protegida (base para el frontend y para los próximos módulos).

Autenticación: la misma cookie de sesión `sesion` (HttpOnly, Secure en producción, SameSite=Lax).
No se usan tokens en localStorage: un script inyectado no podría robar la sesión.

CSRF: toda petición que cambia datos (POST, PUT, PATCH, DELETE) debe enviar la cabecera
`X-CSRF-Token` con el valor del campo `csrf` que entrega `GET /api/v1/yo`
(patrón "doble envío": otra web no puede leer ese valor). Además se exige que, si llega,
la cabecera `Origin` sea la del propio portal.

Errores siempre en JSON: 401 sin sesión, 403 sin permiso o falta 2FA / cambio de clave.
"""
from __future__ import annotations

import functools
import hmac
from urllib.parse import urlparse

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ..nucleo import configuracion as conf
from ..nucleo.web import COOKIE_CSRF, SEGURA, ip_cliente, navegador
from . import servicio
from .permisos import COOKIE_SESION

METODOS_QUE_CAMBIAN = {"POST", "PUT", "PATCH", "DELETE"}


def _error(estado: int, codigo: str, mensaje: str) -> JSONResponse:
    return JSONResponse({"error": codigo, "mensaje": mensaje}, status_code=estado, headers={"Cache-Control": "no-store"})


def _origen_valido(request: Request) -> bool:
    origen = request.headers.get("origin")
    if not origen:
        return True    # navegadores antiguos o clientes no web; el CSRF por cabecera sigue siendo obligatorio
    esperado = urlparse(conf.URL_BASE)
    o = urlparse(origen)
    return (o.scheme, o.netloc) == (esperado.scheme, esperado.netloc)


def requiere_api(*permisos: str):
    def decorador(funcion):
        @functools.wraps(funcion)
        async def envoltura(request: Request):
            sesion = servicio.validar_sesion(request.cookies.get(COOKIE_SESION))
            if sesion is None:
                return _error(401, "sin_sesion", "Inicia sesión.")
            if request.method in METODOS_QUE_CAMBIAN:
                esperado = request.cookies.get(COOKIE_CSRF) or ""
                recibido = request.headers.get("x-csrf-token") or ""
                if not esperado or not hmac.compare_digest(esperado, recibido) or not _origen_valido(request):
                    return _error(403, "csrf", "Falta o no coincide el token CSRF.")
            if sesion.usuario["debe_cambiar_clave"]:
                return _error(403, "cambiar_clave", "Debes cambiar tu contraseña temporal.")
            if sesion.debe_activar_totp:
                return _error(403, "activar_2fa", "Tu rol exige activar la verificación en dos pasos.")
            if permisos and not sesion.puede(*permisos):
                return _error(403, "sin_permiso", "No tienes permiso para esta acción.")
            request.state.sesion = sesion
            return await funcion(request)

        return envoltura

    return decorador


@requiere_api()
async def yo(request: Request):
    """Quién soy, mi empresa, mis roles y permisos, y el token CSRF para las peticiones que cambian datos."""
    import secrets
    s = request.state.sesion
    csrf = request.cookies.get(COOKIE_CSRF) or secrets.token_urlsafe(32)
    r = JSONResponse({
        "usuario": {"id": s.usuario_id, "nombre": s.usuario["nombre"], "correo": s.usuario["correo"],
                    "documento": s.usuario["documento"], "correo_verificado": s.usuario["correo_verificado_en"] is not None,
                    "dos_pasos": s.totp_activo},
        "empresa": {"id": s.empresa_id, "rif": s.empresa["rif"], "razon_social": s.empresa["razon_social"]},
        "roles": sorted(s.roles), "permisos": sorted(s.permisos), "csrf": csrf,
    }, headers={"Cache-Control": "no-store"})
    if request.cookies.get(COOKIE_CSRF) != csrf:
        r.set_cookie(COOKIE_CSRF, csrf, httponly=True, samesite="strict", secure=SEGURA)
    return r


@requiere_api()
async def mis_sesiones(request: Request):
    filas = servicio.sesiones_activas(request.state.sesion)
    return JSONResponse([{"id": str(f["id"]), "creada_en": f["creada_en"].isoformat(), "ip": f["ip"],
                          "navegador": f["navegador"], "es_esta": f["es_esta"]} for f in filas],
                        headers={"Cache-Control": "no-store"})


@requiere_api()
async def salir(request: Request):
    servicio.cerrar_sesion(request.state.sesion, ip_cliente(request), navegador(request))
    r = JSONResponse({"ok": True})
    r.delete_cookie(COOKIE_SESION, path="/")
    return r


@requiere_api("usuarios.ver")
async def usuarios(request: Request):
    """Ejemplo de recurso protegido por permiso y aislado por empresa (RLS)."""
    filas = servicio.listar_usuarios(request.state.sesion)
    return JSONResponse([{"id": str(f["id"]), "nombre": f["nombre"], "correo": f["correo"], "documento": f["documento"],
                          "roles": f["roles"], "activo": f["activo"], "dos_pasos": f["totp_activado_en"] is not None}
                         for f in filas], headers={"Cache-Control": "no-store"})


rutas = [
    Route("/api/v1/yo", yo),
    Route("/api/v1/sesiones", mis_sesiones),
    Route("/api/v1/salir", salir, methods=["POST"]),
    Route("/api/v1/usuarios", usuarios),
]
