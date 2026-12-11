"""Páginas públicas: inicio, verificación por QR y bandeja de mensajes de demostración."""
from __future__ import annotations

from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from .. import config, db
from ..services import recibos as rec
from ..services.facturacion import PLANES
from ..web import redirigir, render


async def inicio(request: Request):
    if request.session.get("uid"):
        return redirigir("/app")
    return render(request, "publico/inicio.html", {"planes": PLANES})


async def verificar_form(request: Request):
    codigo = (request.query_params.get("codigo") or "").strip().upper()
    if codigo:
        return redirigir(f"/verificar/{codigo}")
    return render(request, "publico/verificar.html", {"res": None, "codigo": ""})


async def verificar(request: Request):
    codigo = request.path_params["codigo"].strip().upper()
    res = rec.verificar(codigo)
    if res:
        res["recibo"]["cedula_oculta"] = rec.ocultar_cedula(res["recibo"]["cedula"])
    return render(request, "publico/verificar.html", {"res": res, "codigo": codigo}, 200 if res else 404)


async def bandeja_demo(request: Request):
    if not config.DEMO:
        return PlainTextResponse("No disponible", status_code=404)
    mensajes = db.filas("SELECT * FROM mensaje ORDER BY rowid DESC LIMIT 100")
    return render(request, "publico/bandeja.html", {"mensajes": mensajes})


async def salud(request: Request):
    db.fila("SELECT 1 AS ok")
    return PlainTextResponse("ok")


rutas = [
    Route("/", inicio),
    Route("/verificar", verificar_form),
    Route("/verificar/{codigo}", verificar),
    Route("/dev/bandeja", bandeja_demo),
    Route("/salud", salud),
]
