"""Punto de entrada: `uvicorn app.main:app --reload`"""
from __future__ import annotations

import logging

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from . import config, db
from .routes import empresa, publico, trabajador

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


class CabecerasSeguridad:
    """Cabeceras básicas de seguridad en todas las respuestas."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def enviar(msg):
            if msg["type"] == "http.response.start":
                h = msg.setdefault("headers", [])
                h += [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"SAMEORIGIN"),
                    (b"referrer-policy", b"same-origin"),
                    (b"content-security-policy",
                     b"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-src 'self'"),
                ]
                if not config.DEMO:
                    h.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
            await send(msg)

        await self.app(scope, receive, enviar)


def crear_app() -> Starlette:
    db.inicializar()
    rutas = publico.rutas + empresa.rutas + trabajador.rutas + [
        Mount("/static", app=StaticFiles(directory=str(config.BASE_DIR / "static")), name="static"),
    ]
    middleware = [
        Middleware(CabecerasSeguridad),
        Middleware(SessionMiddleware, secret_key=config.SECRET_KEY, session_cookie="sesion",
                   max_age=8 * 3600, same_site="lax", https_only=not config.DEMO),
    ]
    return Starlette(debug=False, routes=rutas, middleware=middleware)


app = crear_app()
