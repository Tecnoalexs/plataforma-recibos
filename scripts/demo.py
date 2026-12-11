"""Carga datos de demostración (empresa ficticia).

Uso:
    python -m scripts.demo            # empresa, usuarios, trabajadores y archivo de nómina de ejemplo
    python -m scripts.demo --completo # además genera, firma y notifica un lote, con algunas confirmaciones
"""
from __future__ import annotations

import random
import sys
from decimal import Decimal
from pathlib import Path

from openpyxl import Workbook

from app import config, db
from app.security import hash_password
from app.services import nomina
from app.services import recibos as rec

CLAVE_DEMO = "Demo2026segura"
NOMBRES = ["María José", "Carlos Eduardo", "Ana Karina", "Luis Alberto", "Yelitza", "José Gregorio", "Daniela", "Jesús Manuel",
           "Rosa Elena", "Pedro Luis", "Mariela", "Franklin", "Andreína", "Wilmer", "Génesis", "Rafael", "Yusmary", "Óscar",
           "Lisbeth", "Héctor", "Nathaly", "Jhonny", "Carolina", "Edgar", "Milagros"]
APELLIDOS = ["González", "Rodríguez", "Pérez", "Hernández", "García", "Martínez", "López", "Ramírez", "Torres", "Rojas",
             "Díaz", "Mendoza", "Castillo", "Morales", "Silva", "Suárez", "Briceño", "Contreras", "Medina", "Vargas"]
CARGOS = ["Cajero", "Vendedor", "Almacenista", "Supervisor de tienda", "Analista administrativo", "Chofer", "Asistente de RR. HH.",
          "Auxiliar contable", "Coordinador de logística", "Mensajero"]


def crear_base() -> dict:
    db.inicializar()
    if db.fila("SELECT 1 FROM empresa WHERE rif = 'J-40123456-7'"):
        print("Los datos de demostración ya existen.")
        return db.fila("SELECT * FROM empresa WHERE rif = 'J-40123456-7'")
    rnd = random.Random(7)
    eid = db.nuevo_id()
    with db.tx() as con:
        db.insertar(con, "empresa", {"id": eid, "rif": "J-40123456-7", "razon_social": "Comercial Los Andes, C.A.",
                                     "direccion": "Av. Las Américas, Mérida, estado Mérida", "plan": "inicio",
                                     "linea_base": 20, "estado": "activa", "creado_en": db.ahora()})
        for nombre, correo, roles in (("Ana Rodríguez", "admin@demo.ve", "admin,analista"),
                                      ("Luis Pérez", "nomina@demo.ve", "analista"),
                                      ("Carmen Díaz", "firma@demo.ve", "firmante,admin")):
            db.insertar(con, "usuario", {"id": db.nuevo_id(), "empresa_id": eid, "nombre": nombre, "correo": correo,
                                         "pass_hash": hash_password(CLAVE_DEMO), "roles": roles, "activo": 1,
                                         "intentos_fallidos": 0, "creado_en": db.ahora()})
        for i in range(25):
            nombre = f"{NOMBRES[i]} {rnd.choice(APELLIDOS)} {rnd.choice(APELLIDOS)}"
            db.insertar(con, "trabajador", {
                "id": db.nuevo_id(), "empresa_id": eid, "cedula": f"V-{18000000 + i * 137911}", "nombres": nombre,
                "cargo": rnd.choice(CARGOS), "fecha_ingreso": f"20{rnd.randint(15, 25)}-{rnd.randint(1, 12):02d}-01",
                "fecha_egreso": None, "correo": f"trabajador{i + 1}@demo.ve",
                "whatsapp": f"+58414{5550000 + i:07d}" if i % 4 else None, "creado_en": db.ahora()})
    print("Empresa: Comercial Los Andes, C.A. (J-40123456-7)")
    print(f"Usuarios (contraseña {CLAVE_DEMO}): admin@demo.ve, nomina@demo.ve, firma@demo.ve")
    return db.fila("SELECT * FROM empresa WHERE id = ?", (eid,))


def archivo_nomina(empresa_id: str) -> Path:
    rnd = random.Random(11)
    wb = Workbook()
    ws = wb.active
    ws.append(nomina.COLUMNAS_NOMINA)
    for t in db.filas("SELECT cedula FROM trabajador WHERE empresa_id = ? ORDER BY cedula", (empresa_id,)):
        base = Decimal(rnd.choice([650, 700, 800, 950, 1200])).quantize(Decimal("0.01"))
        ws.append([t["cedula"], "001", "Salario básico (quincena)", "A", "VES", float(base)])
        ws.append([t["cedula"], "010", "Bono de alimentación (cestaticket)", "A", "USD", 20.00])
        ws.append([t["cedula"], "020", "Bono de productividad", "A", "USD", float(rnd.choice([40, 60, 80, 100]))])
        ws.append([t["cedula"], "101", "S.S.O. 4%", "D", "VES", float((base * Decimal("0.04")).quantize(Decimal("0.01")))])
        ws.append([t["cedula"], "102", "Régimen Prestacional de Empleo 0,5%", "D", "VES",
                   float((base * Decimal("0.005")).quantize(Decimal("0.01")))])
        ws.append([t["cedula"], "103", "FAOV 1%", "D", "VES", float((base * Decimal("0.01")).quantize(Decimal("0.01")))])
    destino = config.DATA_DIR / "ejemplos" / "nomina-demo.xlsx"
    destino.parent.mkdir(parents=True, exist_ok=True)
    wb.save(destino)
    print(f"Archivo de nómina de ejemplo: {destino}")
    return destino


def flujo_completo(empresa: dict, ruta: Path) -> None:
    contenido = ruta.read_bytes()
    enc, filas = nomina.leer_tabla(ruta.name, contenido)
    cedulas = {r["cedula"] for r in db.filas("SELECT cedula FROM trabajador WHERE empresa_id = ?", (empresa["id"],))}
    tasa = Decimal("245.67")
    res = nomina.validar_nomina(enc, filas, cedulas, tasa)
    analista = db.fila("SELECT * FROM usuario WHERE correo = 'nomina@demo.ve'")
    firmante = db.fila("SELECT * FROM usuario WHERE correo = 'firma@demo.ve'")
    lote = rec.crear_lote(empresa["id"], analista["id"], "2026-11-16", "2026-11-30", "quincenal", tasa, ruta.name, contenido, res)
    rec.generar_recibos(empresa["id"], lote)
    rec.firmar_lote(empresa["id"], lote, firmante)
    rec.notificar_lote(empresa["id"], lote)
    ids = [r["id"] for r in db.filas("SELECT id FROM recibo WHERE lote_id = ? ORDER BY codigo_verif", (lote,))]
    for i, rid in enumerate(ids[:17]):
        rec.marcar_abierto(rid, "190.202.10.%d" % (i + 2), "Mozilla/5.0 (Linux; Android 14)")
        if i < 14:
            obs = "Falta el bono de transporte de noviembre" if i == 3 else None
            rec.confirmar(rid, obs, "190.202.10.%d" % (i + 2), "Mozilla/5.0 (Linux; Android 14)")
    print(f"Lote de demostración firmado y notificado: {len(ids)} recibos, 14 confirmados.")


if __name__ == "__main__":
    e = crear_base()
    ruta = archivo_nomina(e["id"])
    if "--completo" in sys.argv and not db.fila("SELECT 1 FROM lote_nomina WHERE empresa_id = ?", (e["id"],)):
        flujo_completo(e, ruta)
