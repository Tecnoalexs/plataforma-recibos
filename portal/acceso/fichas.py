"""Tokens aleatorios y códigos OTP.

Regla: al navegador o al correo se envía el valor en claro; en la base de datos
solo se guarda su resumen. Si alguien copiara la base, no podría usar ninguno.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

from ..nucleo import configuracion


def nuevo_token() -> tuple[str, str]:
    """Devuelve (token para el navegador, resumen SHA-256 para la base de datos)."""
    token = secrets.token_urlsafe(32)
    return token, resumen(token)


def resumen(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def nuevo_codigo() -> str:
    """Código de 6 dígitos."""
    return f"{secrets.randbelow(1_000_000):06d}"


def resumen_codigo(codigo: str) -> str:
    """HMAC con la clave secreta: un código de 6 dígitos solo con SHA-256 se adivinaría probando el millón de opciones."""
    return hmac.new(configuracion.CLAVE_SECRETA.encode(), codigo.strip().encode(), hashlib.sha256).hexdigest()


def codigo_correcto(codigo: str, resumen_guardado: str) -> bool:
    return hmac.compare_digest(resumen_codigo(codigo), resumen_guardado.strip())


def ocultar_correo(correo: str) -> str:
    """maria.perez@empresa.com → m***z@empresa.com"""
    usuario, _, dominio = correo.partition("@")
    if len(usuario) <= 2:
        return f"{usuario[:1]}***@{dominio}"
    return f"{usuario[0]}***{usuario[-1]}@{dominio}"
