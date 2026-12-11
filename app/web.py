"""Utilidades comunes de las rutas: plantillas, sesión, permisos y CSRF."""
from __future__ import annotations

import functools
from typing import Any, Callable

from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.templating import Jinja2Templates

from . import config, db
from .security import csrf_ok, token_csrf
from .services import pdf as pdf_srv
from .services.recibos import ETIQUETAS

templates = Jinja2Templates(directory=str(config.BASE_DIR / "templates"))
templates.env.filters["dinero"] = pdf_srv.fmt
templates.env.filters["fecha"] = lambda s: pdf_srv._fecha(s) if s else ""
templates.env.filters["fecha_hora"] = lambda s: (pdf_srv._fecha(s) + " " + s[11:16]) if s else ""
templates.env.filters["etiqueta"] = lambda s: ETIQUETAS.get(s, s)
templates.env.globals["DEMO"] = config.DEMO


def ip(request: Request) -> str | None:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None


def ua(request: Request) -> str | None:
    return (request.headers.get("user-agent") or "")[:300] or None


def flash(request: Request, texto: str, tipo: str = "ok") -> None:
    request.session.setdefault("flash", []).append({"texto": texto, "tipo": tipo})


def render(request: Request, plantilla: str, ctx: dict[str, Any] | None = None, status: int = 200) -> HTMLResponse:
    mensajes = request.session.pop("flash", [])
    base = {"request": request, "csrf": token_csrf(request.session), "mensajes": mensajes,
            "usuario": getattr(request.state, "usuario", None), "empresa": getattr(request.state, "empresa", None)}
    return templates.TemplateResponse(request, plantilla, {**base, **(ctx or {})}, status_code=status)


def redirigir(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


async def formulario(request: Request):
    """Lee el formulario y valida el token CSRF."""
    form = await request.form()
    if not csrf_ok(request.session, form.get("csrf")):
        return None
    return form


def prohibido() -> PlainTextResponse:
    return PlainTextResponse("Solicitud no válida (token vencido). Vuelve a cargar la página.", status_code=403)


def requiere(*roles: str) -> Callable:
    """Exige sesión de usuario de empresa y al menos uno de los roles indicados."""

    def deco(fn):
        @functools.wraps(fn)
        async def envoltura(request: Request):
            uid = request.session.get("uid")
            usuario = db.fila("SELECT * FROM usuario WHERE id = ? AND activo = 1", (uid,)) if uid else None
            if usuario is None:
                request.session.pop("uid", None)
                return redirigir("/login?siguiente=" + request.url.path)
            usuario["lista_roles"] = usuario["roles"].split(",")
            request.state.usuario = usuario
            request.state.empresa = db.fila("SELECT * FROM empresa WHERE id = ?", (usuario["empresa_id"],))
            request.state.tenant = db.Tenant(usuario["empresa_id"])
            if roles and not set(roles) & set(usuario["lista_roles"]):
                return render(request, "empresa/sin_permiso.html", status=403)
            return await fn(request)

        return envoltura

    return deco


def requiere_trabajador(fn):
    @functools.wraps(fn)
    async def envoltura(request: Request):
        cedula = request.session.get("t_cedula")
        if not cedula:
            return redirigir("/t/acceso")
        request.state.cedula = cedula
        request.state.trabajadores = db.filas("SELECT * FROM trabajador WHERE cedula = ?", (cedula,))
        return await fn(request)

    return envoltura
