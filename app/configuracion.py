"""Configuración del portal.

Cada valor se lee de una variable de entorno (con el mismo nombre). Si no existe,
se usa el valor por defecto, pensado para trabajar en tu computadora.
"""
import os
from pathlib import Path

# Carpeta donde está este código (app/)
CARPETA_APP = Path(__file__).resolve().parent

# Carpeta donde se guardan la base de datos, los PDF y las llaves de prueba
CARPETA_DATOS = Path(os.getenv("CARPETA_DATOS", CARPETA_APP.parent / "datos"))

# Archivo de la base de datos (SQLite en el prototipo)
RUTA_BD = Path(os.getenv("RUTA_BD", CARPETA_DATOS / "recibos.db"))

# Clave para firmar las sesiones y los códigos OTP. En producción DEBE cambiarse.
CLAVE_SECRETA = os.getenv("CLAVE_SECRETA", "desarrollo-cambiar-esta-clave-en-produccion")

# "desarrollo" (tu computadora) o "produccion" (servidor real)
ENTORNO = os.getenv("ENTORNO", "desarrollo")

# Dirección pública del portal; se usa en el código QR y en los enlaces que recibe el trabajador
URL_BASE = os.getenv("URL_BASE", "http://localhost:8000").rstrip("/")

# En modo demostración los códigos OTP se ven en pantalla y los mensajes en /demo/bandeja
MODO_DEMO = ENTORNO == "desarrollo"

# Códigos OTP: vencen a los 5 minutos y admiten 3 intentos
VIGENCIA_OTP_SEGUNDOS = 300
MAX_INTENTOS_OTP = 3

# Contraseña: la cuenta se bloquea tras 5 intentos fallidos
MAX_INTENTOS_INGRESO = 5

# Proveedor de firma: "simulado" (pruebas) o "procert" (producción, pendiente del contrato)
PROVEEDOR_FIRMA = os.getenv("PROVEEDOR_FIRMA", "simulado")
