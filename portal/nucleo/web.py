"""Utilidades web comunes: plantillas, avisos, protección CSRF, cookies y cabeceras de seguridad."""
from __future__ import annotations

import hmac
import secrets
from typing import Any

from itsdangerous import BadSignature, URLSafeSerializer
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.templating import Jinja2Templates

from . import configuracion

plantillas = Jinja2Templates(directory=str(configuracion.CARPETA_PORTAL / "plantillas"))
plantillas.env.globals["MODO_DEMO"] = configuracion.MODO_DEMO


def _fecha_hora(valor) -> str:
    """2026-12-14 21:05 UTC → 14/12/2026 16:05 (hora de Caracas, UTC−4)."""
    if not valor:
        return ""
    from datetime import timedelta, timezone
    local = valor.astimezone(timezone(timedelta(hours=-4)))
    return local.strftime("%d/%m/%Y %H:%M")


plantillas.env.filters["fecha_hora"] = _fecha_hora

_firmador = URLSafeSerializer(configuracion.CLAVE_SECRETA, salt="avisos")
COOKIE_CSRF = "csrf"
COOKIE_AVISOS = "avisos"
SEGURA = not configuracion.MODO_DEMO    # en producción las cookies solo viajan por HTTPS


def ip_cliente(request: Request) -> str | None:
    """IP del visitante. X-Forwarded-For solo se usa detrás de un proxy de confianza (CONFIAR_PROXY=1)."""
    reenviada = request.headers.get("x-forwarded-for") if configuracion.CONFIAR_PROXY else None
    if reenviada:
        return reenviada.split(",")[0].strip()[:64]
    return request.client.host if request.client else None


def navegador(request: Request) -> str | None:
    return (request.headers.get("user-agent") or "")[:300] or None


# ------------------------------------------------------------------ avisos (mensajes de una sola vez)
def redirigir(url: str, avisos: list[tuple[str, str]] | None = None) -> RedirectResponse:
    """Redirige y, si se indica, deja avisos para la siguiente pantalla. Cada aviso es (tipo, texto)."""
    r = RedirectResponse(url, status_code=303)
    if avisos:
        r.set_cookie(COOKIE_AVISOS, _firmador.dumps(avisos), max_age=60, httponly=True, samesite="lax", secure=SEGURA)
    return r


def _leer_avisos(request: Request) -> list[dict]:
    crudo = request.cookies.get(COOKIE_AVISOS)
    if not crudo:
        return []
    try:
        return [{"tipo": t, "texto": x} for t, x in _firmador.loads(crudo)]
    except (BadSignature, ValueError, TypeError):
        return []


# ------------------------------------------------------------------ CSRF ("doble envío")
# Cada formulario lleva un campo oculto `csrf` igual a la cookie `csrf`. Otra página web no puede
# leer esa cookie, así que no puede fabricar un formulario válido en nombre del usuario.
def _token_csrf(request: Request) -> str:
    return request.cookies.get(COOKIE_CSRF) or secrets.token_urlsafe(32)


async def leer_formulario(request: Request):
    """Lee el formulario y verifica el CSRF. Devuelve None si la verificación falla."""
    datos = await request.form()
    esperado = request.cookies.get(COOKIE_CSRF)
    recibido = datos.get("csrf")
    if not esperado or not recibido or not hmac.compare_digest(esperado, str(recibido)):
        return None
    return datos


def prohibido() -> PlainTextResponse:
    return PlainTextResponse("La página venció. Vuelve atrás, recárgala e inténtalo de nuevo.", status_code=403)


# ------------------------------------------------------------------ mostrar una pantalla
def mostrar(request: Request, plantilla: str, contexto: dict[str, Any] | None = None, estado: int = 200,
            avisos: list[tuple[str, str]] | None = None) -> HTMLResponse:
    csrf = _token_csrf(request)
    lista = _leer_avisos(request) + [{"tipo": t, "texto": x} for t, x in (avisos or [])]
    base = {"request": request, "csrf": csrf, "avisos": lista, "sesion": getattr(request.state, "sesion", None)}
    r = plantillas.TemplateResponse(request, plantilla, {**base, **(contexto or {})}, status_code=estado)
    if request.cookies.get(COOKIE_CSRF) != csrf:
        r.set_cookie(COOKIE_CSRF, csrf, httponly=True, samesite="strict", secure=SEGURA)
    if request.cookies.get(COOKIE_AVISOS):
        r.delete_cookie(COOKIE_AVISOS)
    r.headers["Cache-Control"] = "no-store"
    return r


# ------------------------------------------------------------------ cabeceras de seguridad
class CabecerasSeguridad:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def enviar(mensaje):
            if mensaje["type"] == "http.response.start":
                cab = mensaje.setdefault("headers", [])
                cab += [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"content-security-policy",
                     b"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                     b"form-action 'self'; frame-ancestors 'none'"),
                ]
                if SEGURA:
                    cab.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
            await send(mensaje)

        await self.app(scope, receive, enviar)


__all__ = ["plantillas", "mostrar", "redirigir", "leer_formulario", "prohibido", "ip_cliente", "navegador",
           "CabecerasSeguridad"]
