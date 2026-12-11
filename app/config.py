"""Configuración leída de variables de entorno."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR.parent / "data"))
DB_PATH = Path(os.getenv("DB_PATH", DATA_DIR / "recibos.db"))
SECRET_KEY = os.getenv("SECRET_KEY", "dev-cambiar-esta-clave-en-produccion")
APP_ENV = os.getenv("APP_ENV", "dev")
BASE_URL = os.getenv("BASE_URL", "http://localhost:8000").rstrip("/")

# En modo demo los códigos OTP y los mensajes se ven en /dev/bandeja
DEMO = APP_ENV == "dev"

OTP_TTL_SEGUNDOS = 300
OTP_MAX_INTENTOS = 3
LOGIN_MAX_INTENTOS = 5

# Proveedor de firma: "simulado" (desarrollo) o "procert" (producción, pendiente de contrato)
PROVEEDOR_FIRMA = os.getenv("PROVEEDOR_FIRMA", "simulado")
