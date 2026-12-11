"""Páginas públicas: inicio, verificación por QR y bandeja de mensajes de demostración."""
from __future__ import annotations

from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from .. import bd, configuracion
from ..servicios import recibos as rec
from ..servicios.facturacion import PLANES
from ..comun import redirigir, mostrar


async def inicio(request: Request):
    """Página de inicio pública con la explicación del servicio y los precios."""
    if request.session.get("id_usuario"):
        return redirigir("/empresa")
    return mostrar(request, "publico/inicio.html", {"planes": PLANES})


async def verificar_formulario(request: Request):
    """Formulario para escribir un código de verificación."""
    codigo = (request.query_params.get("codigo") or "").strip().upper()
    if codigo:
        return redirigir(f"/verificar/{codigo}")
    return mostrar(request, "publico/verificar.html", {"resultado": None, "codigo": ""})


async def verificar(request: Request):
    """Resultado de la verificación pública de un recibo (sin montos)."""
    codigo = request.path_params["codigo"].strip().upper()
    resultado = rec.verificar(codigo)
    if resultado:
        resultado["recibo"]["cedula_oculta"] = rec.ocultar_cedula(resultado["recibo"]["cedula"])
    return mostrar(request, "publico/verificar.html", {"resultado": resultado, "codigo": codigo}, 200 if resultado else 404)


async def bandeja_demo(request: Request):
    """Solo en modo demostración: muestra los WhatsApp y correos que en producción se enviarían de verdad."""
    if not configuracion.MODO_DEMO:
        return PlainTextResponse("No disponible", status_code=404)
    mensajes = bd.filas("SELECT * FROM mensaje ORDER BY rowid DESC LIMIT 100")
    return mostrar(request, "publico/bandeja.html", {"mensajes": mensajes})


async def salud(request: Request):
    """Comprobación de que el servidor y la base de datos responden (para el balanceador de carga)."""
    bd.fila("SELECT 1 AS ok")
    return PlainTextResponse("ok")


rutas = [
    Route("/", inicio),
    Route("/verificar", verificar_formulario),
    Route("/verificar/{codigo}", verificar),
    Route("/demo/bandeja", bandeja_demo),
    Route("/salud", salud),
]
