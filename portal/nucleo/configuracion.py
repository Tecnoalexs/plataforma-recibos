"""Configuración del portal, leída de variables de entorno.

En tu computadora copia `.env.ejemplo` como `.env` (en la raíz del proyecto) y ajusta los valores.
"""
import os
from pathlib import Path

CARPETA_PORTAL = Path(__file__).resolve().parent.parent


def _cargar_archivo_env() -> None:
    """Lee el archivo .env de la raíz del proyecto (si existe). Las variables ya definidas no se pisan."""
    archivo = CARPETA_PORTAL.parent / ".env"
    if not archivo.exists():
        return
    for linea in archivo.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        clave, _, valor = linea.partition("=")
        os.environ.setdefault(clave.strip(), valor.strip().strip('"').strip("'"))


_cargar_archivo_env()

# "desarrollo" o "produccion"
ENTORNO = os.getenv("ENTORNO", "desarrollo")

# En modo demostración los correos no salen: se guardan y se ven en /demo/correos
MODO_DEMO = ENTORNO == "desarrollo"

# Conexión de la aplicación (rol portal_app, sujeto a Row-Level Security)
BD_URL = os.getenv("BD_URL", "postgresql://portal_app:cambiar-clave-app@localhost:5432/recibos")

# Conexión de administración (dueño de las tablas); solo la usan las herramientas de migración
BD_URL_ADMIN = os.getenv("BD_URL_ADMIN", "postgresql://recibos_admin:cambiar-clave-admin@localhost:5432/recibos")

# Clave para el HMAC de los códigos OTP. En producción DEBE ser larga y aleatoria.
CLAVE_SECRETA = os.getenv("CLAVE_SECRETA", "desarrollo-cambiar-esta-clave")

# Dirección pública del portal (se usa en los enlaces de los correos)
URL_BASE = os.getenv("URL_BASE", "http://localhost:8000").rstrip("/")

# Correo saliente (producción). Si SMTP_SERVIDOR está vacío, los correos van a la bandeja de demostración.
SMTP_SERVIDOR = os.getenv("SMTP_SERVIDOR", "")
SMTP_PUERTO = int(os.getenv("SMTP_PUERTO", "587"))
SMTP_USUARIO = os.getenv("SMTP_USUARIO", "")
SMTP_CLAVE = os.getenv("SMTP_CLAVE", "")
CORREO_REMITENTE = os.getenv("CORREO_REMITENTE", "ReciboVE <no-responder@recibove.local>")

# ---- Reglas de seguridad del acceso
MAX_INTENTOS_CLAVE = 5            # intentos fallidos antes de bloquear la cuenta
MINUTOS_BLOQUEO = 15              # duración del bloqueo
MINUTOS_CODIGO_OTP = 5            # vigencia del código de 6 dígitos
MAX_INTENTOS_CODIGO = 3           # intentos para escribir el código
MINUTOS_INACTIVIDAD = 60          # la sesión se cierra tras 60 min sin uso
HORAS_SESION_MAXIMA = 8           # y siempre a las 8 horas
MINUTOS_ENLACE_RECUPERACION = 30  # vigencia del enlace de "olvidé mi contraseña"
LARGO_MINIMO_CLAVE = 10
