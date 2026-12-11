"""Envío de mensajes por WhatsApp y correo.

En desarrollo los mensajes se guardan en la tabla `mensaje` y se ven en /dev/bandeja.
En producción se reemplaza `enviar` por los adaptadores de Meta WhatsApp Business API
(plantillas aprobadas de tipo "authentication" y "utility") y de Amazon SES.
"""
from __future__ import annotations

import logging

from .. import db

log = logging.getLogger("notificaciones")


def enviar(canal: str, destino: str, asunto: str, cuerpo: str, empresa_id: str | None = None, con=None) -> None:
    """`con`: conexión abierta, si la llamada ocurre dentro de una transacción."""
    reg = {"id": db.nuevo_id(), "empresa_id": empresa_id, "canal": canal, "destino": destino,
           "asunto": asunto, "cuerpo": cuerpo, "estado": "enviado", "creado_en": db.ahora()}
    if con is not None:
        db.insertar(con, "mensaje", reg)
    else:
        with db.tx() as c:
            db.insertar(c, "mensaje", reg)
    log.info("[%s → %s] %s", canal, destino, asunto)


def enviar_a_trabajador(trabajador: dict, asunto: str, cuerpo: str, con=None) -> list[str]:
    """WhatsApp primero; correo como respaldo. Devuelve los canales usados."""
    canales = []
    if trabajador.get("whatsapp"):
        enviar("whatsapp", trabajador["whatsapp"], asunto, cuerpo, trabajador["empresa_id"], con)
        canales.append("whatsapp")
    if trabajador.get("correo"):
        enviar("correo", trabajador["correo"], asunto, cuerpo, trabajador["empresa_id"], con)
        canales.append("correo")
    return canales


def ocultar(destino: str) -> str:
    """+584141234567 → +58414***4567 ; maria@correo.com → m***@correo.com"""
    if "@" in destino:
        u, d = destino.split("@", 1)
        return (u[:1] + "***@" + d) if u else destino
    return destino[:6] + "***" + destino[-4:] if len(destino) > 10 else destino
