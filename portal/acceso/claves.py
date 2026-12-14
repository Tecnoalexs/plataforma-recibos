"""Contraseñas: cifrado, verificación y política.

Se usa scrypt, incluido en Python, con una sal aleatoria por usuario. El resultado
guarda sus propios parámetros (`scrypt$n$r$p$sal$resumen`), así se pueden subir los
costos en el futuro sin invalidar las claves existentes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import unicodedata

from ..nucleo import configuracion

N, R, P, LARGO = 2**15, 8, 1, 32       # unos 32 MB de memoria y ~50 ms por verificación
LARGO_MAXIMO = 128                     # evita que alguien envíe claves gigantes para saturar el servidor

# Claves que nunca se aceptan aunque cumplan las reglas
CLAVES_COMUNES = {
    "1234567890", "12345678910", "123456789a", "contraseña1", "contrasena1", "password1", "password12",
    "qwerty1234", "venezuela1", "venezuela123", "caracas123", "abc1234567", "1q2w3e4r5t", "admin12345",
    "clave12345", "recibos123", "nomina1234", "iloveyou12", "a123456789", "1234567890a",
}


def cifrar_clave(clave: str) -> str:
    sal = secrets.token_bytes(16)
    resumen = hashlib.scrypt(clave.encode(), salt=sal, n=N, r=R, p=P, dklen=LARGO, maxmem=64 * 1024 * 1024)
    return f"scrypt${N}${R}${P}${base64.b64encode(sal).decode()}${base64.b64encode(resumen).decode()}"


def verificar_clave(clave: str, guardada: str) -> bool:
    """Compara en tiempo constante. Devuelve False ante cualquier formato inválido."""
    try:
        algoritmo, n, r, p, sal, resumen = guardada.split("$")
        if algoritmo != "scrypt" or len(clave) > LARGO_MAXIMO:
            return False
        calculado = hashlib.scrypt(clave.encode(), salt=base64.b64decode(sal), n=int(n), r=int(r), p=int(p),
                                   dklen=len(base64.b64decode(resumen)), maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(calculado, base64.b64decode(resumen))
    except (ValueError, TypeError):
        return False


# Resumen de una clave cualquiera: se verifica contra él cuando el correo no existe,
# para que la respuesta tarde lo mismo y no revele qué correos están registrados.
CLAVE_FALSA = cifrar_clave(secrets.token_urlsafe(16))


def _sin_acentos(texto: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", texto.lower()) if unicodedata.category(c) != "Mn")


def errores_de_politica(clave: str, correo: str = "", nombre: str = "") -> list[str]:
    """Devuelve la lista de reglas que la clave no cumple (vacía si está bien)."""
    errores = []
    minimo = configuracion.LARGO_MINIMO_CLAVE
    if len(clave) < minimo:
        errores.append(f"Debe tener al menos {minimo} caracteres.")
    if len(clave) > LARGO_MAXIMO:
        errores.append(f"Debe tener como máximo {LARGO_MAXIMO} caracteres.")
    if not re.search(r"[A-Za-zÁÉÍÓÚÑáéíóúñ]", clave) or not re.search(r"\d", clave):
        errores.append("Debe combinar letras y números.")
    baja = _sin_acentos(clave)
    if baja in CLAVES_COMUNES or len(set(baja)) <= 3:
        errores.append("Es demasiado común o fácil de adivinar.")
    usuario_correo = _sin_acentos(correo.split("@")[0])
    if len(usuario_correo) >= 4 and usuario_correo in baja:
        errores.append("No debe contener tu correo.")
    for parte in _sin_acentos(nombre).split():
        if len(parte) >= 4 and parte in baja:
            errores.append("No debe contener tu nombre.")
            break
    return errores


def clave_temporal() -> str:
    """Clave aleatoria para usuarios nuevos; se obliga a cambiarla en el primer ingreso."""
    alfabeto = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ"
    letras = "".join(secrets.choice(alfabeto) for _ in range(8))
    return f"{letras[:4]}-{secrets.randbelow(9000) + 1000}-{letras[4:]}"
