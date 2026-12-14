"""Control de acceso a las pantallas.

    @requiere_sesion()                    # cualquier usuario con sesión
    @requiere_sesion("admin")             # solo administradores
    @requiere_sesion("admin", "analista") # administradores o analistas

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


def poner_cookie_sesion(respuesta, token: str) -> None:
    from ..nucleo import configuracion as conf
    respuesta.set_cookie(COOKIE_SESION, token, max_age=conf.HORAS_SESION_MAXIMA * 3600, httponly=True,
                         samesite="lax", secure=SEGURA, path="/")


def requiere_sesion(*roles: str):
    def decorador(funcion):
        @functools.wraps(funcion)
        async def envoltura(request: Request):
            sesion = servicio.validar_sesion(request.cookies.get(COOKIE_SESION))
            if sesion is None:
                r = redirigir("/ingresar", [("info", "Tu sesión terminó. Vuelve a ingresar.")]
                              if request.cookies.get(COOKIE_SESION) else None)
                r.delete_cookie(COOKIE_SESION, path="/")
                return r
            request.state.sesion = sesion
            if sesion.usuario["debe_cambiar_clave"] and request.url.path not in PERMITIDAS_CON_CLAVE_TEMPORAL:
                return redirigir("/cuenta/clave", [("info", "Antes de continuar, crea tu propia contraseña.")])
            if roles and not sesion.tiene_rol(*roles):
                return mostrar(request, "acceso/sin_permiso.html", estado=403)
            return await funcion(request)

        return envoltura

    return decorador
