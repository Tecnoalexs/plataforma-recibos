"""Envío de correos.

- Sin SMTP configurado (desarrollo): el correo se guarda en la tabla `correo_saliente`
  y se ve en /demo/correos.
- Con SMTP_SERVIDOR configurado (producción): se envía con STARTTLS, por ejemplo
  a través de Amazon SES o del servidor de correo de la empresa.
"""
from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from ..nucleo import configuracion

log = logging.getLogger("correo")


def enviar(con, destino: str, asunto: str, cuerpo: str) -> None:
    """`con` es la conexión abierta: el correo de demostración se guarda en la misma transacción.

    Sin destino (trabajador sin correo) no se envía nada: los avisos simplemente no aplican.
    """
    if not destino:
        return
    if not configuracion.SMTP_SERVIDOR:
        con.execute("INSERT INTO correo_saliente (destino, asunto, cuerpo) VALUES (%s, %s, %s)",
                    (destino, asunto, cuerpo))
        log.info("Correo de demostración para %s: %s", destino, asunto)
        return
    mensaje = EmailMessage()
    mensaje["From"] = configuracion.CORREO_REMITENTE
    mensaje["To"] = destino
    mensaje["Subject"] = asunto
    mensaje.set_content(cuerpo)
    with smtplib.SMTP(configuracion.SMTP_SERVIDOR, configuracion.SMTP_PUERTO, timeout=15) as smtp:
        smtp.starttls()
        if configuracion.SMTP_USUARIO:
            smtp.login(configuracion.SMTP_USUARIO, configuracion.SMTP_CLAVE)
        smtp.send_message(mensaje)
