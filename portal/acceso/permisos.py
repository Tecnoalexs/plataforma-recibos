"""Control de acceso a las pantallas y a la API.

    @requiere_sesion()                         # cualquier usuario con sesión
    @requiere_sesion("admin")                  # por rol (compatibilidad con el módulo 1)
    @requiere_permiso("usuarios.gestionar")    # por permiso (preferido: los roles se arman con permisos)

Reglas que se aplican siempre, en este orden:
  1. Sin sesión válida → a /ingresar.
  2. Clave temporal → solo puede ir a /cuenta/clave (y salir).
  3. Rol que exige 2FA sin autenticador activado → solo puede activarlo (y salir).
  4. Falta el rol o el permiso → 403.

La cookie `sesion` guarda un token aleatorio; en la base de datos solo está su resumen.
"""
from __future__ import annotations

import functools

from starlette.requests import Request

from ..nucleo.web import SEGURA, mostrar, redirigir
from . import servicio

COOKIE_SESION = "sesion"
COOKIE_INGRESO = "ingreso"   # ficha del ingreso pendiente mientras se escribe el código

# Pantallas a las que se puede entrar aunque haya que cambiar la clave temporal
PERMITIDAS_CON_CLAVE_TEMPORAL = {"/cuenta/clave", "/salir"}
# …y aunque falte activar el autenticador obligatorio
PERMITIDAS_SIN_2FA = {"/cuenta/2fa", "/cuenta/2fa/activar", "/cuenta/2fa/codigos", "/cuenta/clave", "/salir"}


def poner_cookie_sesion(respuesta, token: str) -> None:
    from ..nucleo import configuracion as conf
    respuesta.set_cookie(COOKIE_SESION, token, max_age=conf.HORAS_SESION_MAXIMA * 3600, httponly=True,
                         samesite="lax", secure=SEGURA, path="/")


def _control(request: Request, roles: tuple[str, ...] = (), permisos: tuple[str, ...] = ()):
    """Devuelve una respuesta si hay que cortar la petición, o None si puede seguir."""
    sesion = servicio.validar_sesion(request.cookies.get(COOKIE_SESION))
    if sesion is None:
        r = redirigir("/ingresar", [("info", "Tu sesión terminó. Vuelve a ingresar.")]
                      if request.cookies.get(COOKIE_SESION) else None)
        r.delete_cookie(COOKIE_SESION, path="/")
        return r
    request.state.sesion = sesion
    ruta = request.url.path
    if sesion.usuario["debe_cambiar_clave"] and ruta not in PERMITIDAS_CON_CLAVE_TEMPORAL:
        return redirigir("/cuenta/clave", [("info", "Antes de continuar, crea tu propia contraseña.")])
    if sesion.debe_activar_totp and ruta not in PERMITIDAS_SIN_2FA:
        return redirigir("/cuenta/2fa", [("info", "Tu rol exige la verificación en dos pasos. Actívala para continuar.")])
    if roles and not sesion.tiene_rol(*roles):
        return mostrar(request, "acceso/sin_permiso.html", estado=403)
    if permisos and not sesion.puede(*permisos):
        return mostrar(request, "acceso/sin_permiso.html", estado=403)
    return None


def requiere_sesion(*roles: str):
    def decorador(funcion):
        @functools.wraps(funcion)
        async def envoltura(request: Request):
            corte = _control(request, roles=roles)
            return corte if corte is not None else await funcion(request)

        return envoltura

    return decorador


def requiere_permiso(*permisos: str):
    """Deja pasar si el usuario tiene al menos uno de los permisos indicados."""
    def decorador(funcion):
        @functools.wraps(funcion)
        async def envoltura(request: Request):
            corte = _control(request, permisos=permisos)
            return corte if corte is not None else await funcion(request)

        return envoltura

    return decorador
