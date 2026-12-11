"""Utilidades comunes de las rutas: plantillas, sesión, permisos y CSRF."""
from __future__ import annotations

import functools
from typing import Any, Callable

from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.templating import Jinja2Templates

from . import bd, configuracion
from .seguridad import csrf_valido, obtener_token_csrf
from .servicios import pdf as pdf_srv
from .servicios.recibos import ETIQUETAS

plantillas = Jinja2Templates(directory=str(configuracion.CARPETA_APP / "plantillas"))
plantillas.env.filters["dinero"] = pdf_srv.formato_dinero
plantillas.env.filters["fecha"] = lambda s: pdf_srv.formato_fecha(s) if s else ""
plantillas.env.filters["fecha_hora"] = lambda s: (pdf_srv.formato_fecha(s) + " " + s[11:16]) if s else ""
plantillas.env.filters["etiqueta"] = lambda s: ETIQUETAS.get(s, s)
plantillas.env.globals["MODO_DEMO"] = configuracion.MODO_DEMO


def ip_cliente(request: Request) -> str | None:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None


def navegador(request: Request) -> str | None:
    return (request.headers.get("user-agent") or "")[:300] or None


def avisar(request: Request, texto: str, tipo: str = "ok") -> None:
    request.session.setdefault("avisar", []).append({"texto": texto, "tipo": tipo})


def mostrar(request: Request, plantilla: str, ctx: dict[str, Any] | None = None, status: int = 200) -> HTMLResponse:
    mensajes = request.session.pop("avisar", [])
    base = {"request": request, "csrf": obtener_token_csrf(request.session), "mensajes": mensajes,
            "usuario": getattr(request.state, "usuario", None), "empresa": getattr(request.state, "empresa", None)}
    return plantillas.TemplateResponse(request, plantilla, {**base, **(ctx or {})}, status_code=status)


def redirigir(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


async def formulario(request: Request):
    """Lee el formulario y valida el token CSRF."""
    form = await request.form()
    if not csrf_valido(request.session, form.get("csrf")):
        return None
    return form


def prohibido() -> PlainTextResponse:
    return PlainTextResponse("Solicitud no válida (token vencido). Vuelve a cargar la página.", status_code=403)


def requiere(*roles: str) -> Callable:
    """Exige sesión de usuario de empresa y al menos uno de los roles indicados."""

    def decorador(funcion):
        @functools.wraps(funcion)
        async def envoltura(request: Request):
            id_usuario = request.session.get("id_usuario")
            usuario = bd.fila("SELECT * FROM usuario WHERE id = ? AND activo = 1", (id_usuario,)) if id_usuario else None
            if usuario is None:
                request.session.pop("id_usuario", None)
                return redirigir("/ingresar?siguiente=" + request.url.path)
            usuario["lista_roles"] = usuario["roles"].split(",")
            request.state.usuario = usuario
            request.state.empresa = bd.fila("SELECT * FROM empresa WHERE id = ?", (usuario["empresa_id"],))
            request.state.filtro_empresa = bd.FiltroEmpresa(usuario["empresa_id"])
            if roles and not set(roles) & set(usuario["lista_roles"]):
                return mostrar(request, "empresa/sin_permiso.html", status=403)
            return await funcion(request)

        return envoltura

    return decorador


def requiere_trabajador(funcion):
    @functools.wraps(funcion)
    async def envoltura(request: Request):
        cedula = request.session.get("t_cedula")
        if not cedula:
            return redirigir("/t/acceso")
        request.state.cedula = cedula
        request.state.trabajadores = bd.filas("SELECT * FROM trabajador WHERE cedula = ?", (cedula,))
        return await funcion(request)

    return envoltura
