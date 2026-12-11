"""Contraseñas, códigos OTP, CSRF y bitácoras encadenadas por hash."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from . import bd, configuracion

# ---------------------------------------------------------------- contraseñas
# scrypt viene en la biblioteca estándar; en producción puede cambiarse a Argon2id.
_N, _R, _P = 2**14, 8, 1


def cifrar_clave(clave: str) -> str:
    sal = secrets.token_bytes(16)
    dk = hashlib.scrypt(clave.encode(), salt=sal, n=_N, r=_R, p=_P, dklen=32)
    return "scrypt$" + base64.b64encode(sal).decode() + "$" + base64.b64encode(dk).decode()


def verificar_clave(clave: str, guardado: str) -> bool:
    try:
        _, sal_b64, dk_b64 = guardado.split("$")
        sal = base64.b64decode(sal_b64)
        esperado = base64.b64decode(dk_b64)
    except ValueError:
        return False
    dk = hashlib.scrypt(clave.encode(), salt=sal, n=_N, r=_R, p=_P, dklen=32)
    return hmac.compare_digest(dk, esperado)


def clave_valida(clave: str) -> bool:
    return len(clave) >= 10 and any(c.isdigit() for c in clave) and any(c.isalpha() for c in clave)


# ---------------------------------------------------------------- OTP
def _resumen_otp(codigo: str) -> str:
    return hmac.new(configuracion.CLAVE_SECRETA.encode(), codigo.encode(), hashlib.sha256).hexdigest()


def crear_codigo_otp(proposito: str, sujeto: str) -> str:
    """Genera un código de 6 dígitos; invalida los anteriores del mismo propósito y sujeto."""
    codigo = f"{secrets.randbelow(1_000_000):06d}"
    with bd.transaccion() as con:
        con.execute("UPDATE otp SET usado = 1 WHERE proposito = ? AND sujeto = ? AND usado = 0", (proposito, sujeto))
        bd.insertar(con, "otp", {
            "id": bd.nuevo_id(), "proposito": proposito, "sujeto": sujeto,
            "codigo_cifrado": _resumen_otp(codigo), "expira_en": time.time() + configuracion.VIGENCIA_OTP_SEGUNDOS,
            "intentos": 0, "usado": 0, "creado_en": bd.ahora(),
        })
    return codigo


def verificar_codigo_otp(proposito: str, sujeto: str, codigo: str) -> tuple[bool, str]:
    """Devuelve (ok, mensaje). Máximo 3 intentos y 5 minutos de vigencia."""
    codigo = (codigo or "").strip()
    with bd.transaccion() as con:
        r = con.execute(
            "SELECT * FROM otp WHERE proposito = ? AND sujeto = ? AND usado = 0 ORDER BY creado_en DESC LIMIT 1",
            (proposito, sujeto),
        ).fetchone()
        if r is None:
            return False, "No hay un código vigente. Solicita uno nuevo."
        if time.time() > r["expira_en"]:
            con.execute("UPDATE otp SET usado = 1 WHERE id = ?", (r["id"],))
            return False, "El código venció. Solicita uno nuevo."
        if r["intentos"] >= configuracion.MAX_INTENTOS_OTP:
            con.execute("UPDATE otp SET usado = 1 WHERE id = ?", (r["id"],))
            return False, "Superaste los intentos permitidos. Solicita un código nuevo."
        if not hmac.compare_digest(_resumen_otp(codigo), r["codigo_cifrado"]):
            con.execute("UPDATE otp SET intentos = intentos + 1 WHERE id = ?", (r["id"],))
            restantes = configuracion.MAX_INTENTOS_OTP - r["intentos"] - 1
            return False, f"Código incorrecto. Te quedan {restantes} intento(s)."
        con.execute("UPDATE otp SET usado = 1 WHERE id = ?", (r["id"],))
    return True, "ok"


# ---------------------------------------------------------------- CSRF
def obtener_token_csrf(session: dict) -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def csrf_valido(session: dict, recibido: str | None) -> bool:
    esperado = session.get("csrf")
    return bool(esperado and recibido and hmac.compare_digest(esperado, recibido))


# ---------------------------------------------------------------- bitácoras encadenadas
def _encadenar(hash_anterior: str, registro: dict[str, Any]) -> str:
    cuerpo = json.dumps(registro, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256((hash_anterior + cuerpo).encode()).hexdigest()


HASH_INICIAL = "0" * 64


def auditar(empresa_id: str, accion: str, usuario_id: str | None = None, objeto: str | None = None,
            detalle: dict | None = None, ip: str | None = None) -> None:
    with bd.transaccion() as con:
        anterior = con.execute(
            "SELECT hash FROM auditoria WHERE empresa_id = ? ORDER BY rowid DESC LIMIT 1", (empresa_id,)
        ).fetchone()
        hash_anterior = anterior["hash"] if anterior else HASH_INICIAL
        reg = {
            "id": bd.nuevo_id(), "empresa_id": empresa_id, "usuario_id": usuario_id, "accion": accion,
            "objeto": objeto, "detalle": json.dumps(detalle or {}, ensure_ascii=False), "ip": ip,
            "creado_en": bd.ahora(),
        }
        reg["hash_anterior"] = hash_anterior
        reg["hash"] = _encadenar(hash_anterior, {k: v for k, v in reg.items() if k not in ("hash",)})
        bd.insertar(con, "auditoria", reg)


def registrar_evidencia(con, empresa_id: str, recibo_id: str, evento: str, detalle: dict | None = None,
                        ip: str | None = None, navegador: str | None = None) -> None:
    """Agrega un evento al expediente del recibo, encadenado con el anterior."""
    anterior = con.execute(
        "SELECT hash FROM evidencia WHERE recibo_id = ? ORDER BY rowid DESC LIMIT 1", (recibo_id,)
    ).fetchone()
    hash_anterior = anterior["hash"] if anterior else HASH_INICIAL
    reg = {
        "id": bd.nuevo_id(), "empresa_id": empresa_id, "recibo_id": recibo_id, "evento": evento,
        "detalle": json.dumps(detalle or {}, ensure_ascii=False), "ip": ip, "navegador": navegador,
        "creado_en": bd.ahora(), "hash_anterior": hash_anterior,
    }
    reg["hash"] = _encadenar(hash_anterior, reg)
    bd.insertar(con, "evidencia", reg)


def verificar_cadena(registros: list[dict]) -> bool:
    """Comprueba que nadie alteró ni borró eventos de una cadena."""
    anterior = HASH_INICIAL
    for r in registros:
        if r["hash_anterior"] != anterior:
            return False
        base = {k: v for k, v in r.items() if k != "hash"}
        if _encadenar(anterior, base) != r["hash"]:
            return False
        anterior = r["hash"]
    return True
