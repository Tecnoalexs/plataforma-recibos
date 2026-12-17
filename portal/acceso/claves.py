"""Contraseñas: cifrado, verificación y política.

Se usa **Argon2id** (ganador de la Password Hashing Competition y recomendado por OWASP), con
una sal aleatoria por usuario. El texto guardado incluye sus parámetros
(`$argon2id$v=19$m=65536,t=3,p=4$sal$resumen`), así se pueden subir los costos sin invalidar claves.

Las claves antiguas cifradas con scrypt (`scrypt$n$r$p$sal$resumen`) se siguen aceptando y se
vuelven a cifrar con Argon2id la próxima vez que la persona ingresa (`necesita_recifrar`).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import unicodedata

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from ..nucleo import configuracion

# RFC 9106, segunda opción recomendada: 64 MiB de memoria, 3 pasadas, 4 hilos (~50-80 ms)
_argon = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4, hash_len=32, salt_len=16)
LARGO_MAXIMO = 128                     # evita que alguien envíe claves gigantes para saturar el servidor

# Claves que nunca se aceptan aunque cumplan las reglas
CLAVES_COMUNES = {
    "1234567890", "12345678910", "123456789a", "contraseña1", "contrasena1", "password1", "password12",
    "qwerty1234", "venezuela1", "venezuela123", "caracas123", "abc1234567", "1q2w3e4r5t", "admin12345",
    "clave12345", "recibos123", "nomina1234", "iloveyou12", "a123456789", "1234567890a",
}


def cifrar_clave(clave: str) -> str:
    """Devuelve el resumen Argon2id de la clave (nunca la clave en claro)."""
    return _argon.hash(clave)


def _verificar_scrypt(clave: str, guardada: str) -> bool:
    algoritmo, n, r, p, sal, resumen = guardada.split("$")
    if algoritmo != "scrypt":
        return False
    calculado = hashlib.scrypt(clave.encode(), salt=base64.b64decode(sal), n=int(n), r=int(r), p=int(p),
                               dklen=len(base64.b64decode(resumen)), maxmem=64 * 1024 * 1024)
    return hmac.compare_digest(calculado, base64.b64decode(resumen))


def verificar_clave(clave: str, guardada: str) -> bool:
    """Compara en tiempo constante. Acepta Argon2id y scrypt antiguo. False ante cualquier formato inválido."""
    if not guardada or len(clave or "") > LARGO_MAXIMO:
        return False
    try:
        if guardada.startswith("$argon2"):
            return _argon.verify(guardada, clave)
        return _verificar_scrypt(clave, guardada)
    except (VerifyMismatchError, VerificationError, InvalidHashError, ValueError, TypeError):
        return False


def necesita_recifrar(guardada: str) -> bool:
    """True si la clave está en scrypt o en Argon2id con parámetros más débiles que los actuales."""
    if not guardada.startswith("$argon2id"):
        return True
    try:
        return _argon.check_needs_rehash(guardada)
    except InvalidHashError:
        return True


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
