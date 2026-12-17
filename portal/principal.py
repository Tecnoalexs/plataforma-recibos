"""Punto de entrada del portal (versión PostgreSQL).

    uvicorn portal.principal:aplicacion --reload

Por ahora contiene el módulo de acceso. Cada módulo nuevo agrega sus rutas aquí.
"""
from __future__ import annotations

import logging

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from .acceso import api, rutas as acceso
from .nucleo import configuracion
from .nucleo.web import CabecerasSeguridad

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def crear_aplicacion() -> Starlette:
    rutas = acceso.rutas + api.rutas + [
        Mount("/estaticos", app=StaticFiles(directory=str(configuracion.CARPETA_PORTAL / "estaticos")), name="estaticos"),
    ]
    return Starlette(debug=False, routes=rutas, middleware=[Middleware(CabecerasSeguridad)])


aplicacion = crear_aplicacion()
