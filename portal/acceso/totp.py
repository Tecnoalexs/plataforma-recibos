"""Segundo factor con aplicación autenticadora (TOTP, RFC 6238).

Compatible con Google Authenticator, Microsoft Authenticator, 1Password, Authy y similares:
SHA-1, 6 dígitos, pasos de 30 segundos (los valores que todas aceptan).

Seguridad:
  * El secreto se guarda **cifrado con AES-256-GCM**. La clave de cifrado sale de
    `CLAVE_CIFRADO` (o, si no está, se deriva de `CLAVE_SECRETA`) y nunca está en la base de datos.
    El id del usuario va como dato asociado: un secreto copiado a otro usuario no se puede descifrar.
  * Se acepta el paso actual y uno antes o después (±30 s de desfase del reloj del teléfono).
  * Anti-repetición: se guarda el último paso aceptado y no se acepta otro igual o anterior,
    así un código visto por encima del hombro no sirve dos veces.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..nucleo import configuracion

PERIODO = 30
DIGITOS = 6
VENTANA = 1          # pasos aceptados antes y después del actual
EMISOR = "ReciboVE"


# ------------------------------------------------------------------ secreto
def nuevo_secreto() -> str:
    """160 bits aleatorios en base32 (lo que se escribe a mano si no se puede leer el QR)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _bytes_secreto(secreto: str) -> bytes:
    limpio = secreto.replace(" ", "").upper()
    return base64.b32decode(limpio + "=" * (-len(limpio) % 8))


def _clave_cifrado() -> bytes:
    propia = configuracion.CLAVE_CIFRADO
    if propia:
        return hashlib.sha256(propia.encode()).digest()
    return hashlib.sha256(b"recibove-totp-v1|" + configuracion.CLAVE_SECRETA.encode()).digest()


def cifrar_secreto(secreto: str, usuario_id: str) -> str:
    nonce = secrets.token_bytes(12)
    cifrado = AESGCM(_clave_cifrado()).encrypt(nonce, secreto.encode(), str(usuario_id).encode())
    return "v1$" + base64.b64encode(nonce).decode() + "$" + base64.b64encode(cifrado).decode()


def descifrar_secreto(guardado: str, usuario_id: str) -> str:
    version, nonce, cifrado = guardado.split("$")
    if version != "v1":
        raise ValueError("Versión de cifrado desconocida")
    return AESGCM(_clave_cifrado()).decrypt(base64.b64decode(nonce), base64.b64decode(cifrado),
                                            str(usuario_id).encode()).decode()


# ------------------------------------------------------------------ códigos
def paso_actual(instante: float | None = None) -> int:
    return int((time.time() if instante is None else instante) // PERIODO)


def codigo_para_paso(secreto: str, paso: int) -> str:
    """HOTP (RFC 4226) aplicado al número de paso."""
    resumen = hmac.new(_bytes_secreto(secreto), struct.pack(">Q", paso), hashlib.sha1).digest()
    desplazamiento = resumen[-1] & 0x0F
    numero = struct.unpack(">I", resumen[desplazamiento:desplazamiento + 4])[0] & 0x7FFFFFFF
    return str(numero % 10 ** DIGITOS).zfill(DIGITOS)


def verificar(secreto: str, codigo: str, ultimo_paso: int | None, instante: float | None = None) -> int | None:
    """Devuelve el paso aceptado (para guardarlo) o None. Rechaza pasos ya usados."""
    codigo = (codigo or "").replace(" ", "").strip()
    if len(codigo) != DIGITOS or not codigo.isdigit():
        return None
    actual = paso_actual(instante)
    aceptado = None
    for paso in range(actual - VENTANA, actual + VENTANA + 1):
        if hmac.compare_digest(codigo_para_paso(secreto, paso), codigo):   # se recorren todos: tiempo constante
            aceptado = paso
    if aceptado is None or (ultimo_paso is not None and aceptado <= ultimo_paso):
        return None
    return aceptado


# ------------------------------------------------------------------ activación en el teléfono
def uri(secreto: str, cuenta: str) -> str:
    """otpauth://totp/ReciboVE:ana%40empresa.com?secret=…&issuer=ReciboVE&…"""
    etiqueta = quote(f"{EMISOR}:{cuenta}", safe=":@")
    datos = urlencode({"secret": secreto, "issuer": EMISOR, "algorithm": "SHA1", "digits": DIGITOS, "period": PERIODO})
    return f"otpauth://totp/{etiqueta}?{datos}"


def qr_svg_data_uri(texto: str) -> str:
    """QR como imagen SVG embebida (data:), permitido por la CSP sin JavaScript."""
    import segno
    return segno.make(texto, error="m").svg_data_uri(scale=5, border=2, dark="#0b1020", light="#ffffff")


def secreto_legible(secreto: str) -> str:
    """ABCD EFGH IJKL… para escribirlo a mano."""
    return " ".join(secreto[i:i + 4] for i in range(0, len(secreto), 4))


# ------------------------------------------------------------------ códigos de recuperación
CANTIDAD_RECUPERACION = 10
_ALFABETO = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # sin 0/O ni 1/I para no confundirse


def nuevos_codigos_recuperacion() -> list[str]:
    """10 códigos de un solo uso, por ejemplo 7KQ4M-X2PZD (50 bits cada uno)."""
    codigos = set()
    while len(codigos) < CANTIDAD_RECUPERACION:
        crudo = "".join(secrets.choice(_ALFABETO) for _ in range(10))
        codigos.add(f"{crudo[:5]}-{crudo[5:]}")
    return sorted(codigos)


def normalizar_recuperacion(codigo: str) -> str:
    return "".join(c for c in (codigo or "").upper() if c.isalnum())


def parece_recuperacion(codigo: str) -> bool:
    n = normalizar_recuperacion(codigo)
    return len(n) == 10 and not n.isdigit()


def resumen_recuperacion(codigo: str) -> str:
    """HMAC-SHA-256 con la clave secreta: en la base de datos nunca queda el código."""
    return hmac.new(configuracion.CLAVE_SECRETA.encode(), b"recuperacion|" + normalizar_recuperacion(codigo).encode(),
                    hashlib.sha256).hexdigest()
