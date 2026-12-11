"""Punto de entrada: `uvicorn app.principal:aplicacion --reload`"""
from __future__ import annotations

import logging

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from . import bd, configuracion
from .rutas import empresa, publico, trabajador

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


class CabecerasSeguridad:
    """Cabeceras básicas de seguridad en todas las respuestas."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def enviar(mensaje):
            if mensaje["type"] == "http.response.start":
                h = mensaje.setdefault("headers", [])
                h += [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"SAMEORIGIN"),
                    (b"referrer-policy", b"same-origin"),
                    (b"content-security-policy",
                     b"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-src 'self'"),
                ]
                if not configuracion.MODO_DEMO:
                    h.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
            await send(mensaje)

        await self.app(scope, receive, enviar)


def crear_aplicacion() -> Starlette:
    bd.inicializar()
    rutas = publico.rutas + empresa.rutas + trabajador.rutas + [
        Mount("/estaticos", app=StaticFiles(directory=str(configuracion.CARPETA_APP / "estaticos")), name="estaticos"),
    ]
    middleware = [
        Middleware(CabecerasSeguridad),
        Middleware(SessionMiddleware, secret_key=configuracion.CLAVE_SECRETA, session_cookie="sesion",
                   max_age=8 * 3600, same_site="lax", https_only=not configuracion.MODO_DEMO),
    ]
    return Starlette(debug=False, routes=rutas, middleware=middleware)


aplicacion = crear_aplicacion()
