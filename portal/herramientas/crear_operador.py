"""Crea un operador de la plataforma (y la empresa especial de la plataforma si no existe).

    python -m portal.herramientas.crear_operador --nombre "Ana Operadora" --correo ana@recibove.com

Muestra una contraseña temporal. En el primer ingreso el operador cambia la clave y activa
su aplicación autenticadora (es obligatorio). Usa BD_URL_ADMIN.
"""
from __future__ import annotations

import argparse
import sys

import psycopg
from psycopg.rows import dict_row

from ..acceso import claves
from ..nucleo import configuracion

RIF_PLATAFORMA = "J-00000000-0"


def crear_operador(nombre: str, correo: str, clave: str | None = None, url_admin: str | None = None) -> dict:
    temporal = clave is None
    clave = clave or claves.clave_temporal()
    with psycopg.connect(url_admin or configuracion.BD_URL_ADMIN, row_factory=dict_row) as con:
        pl = con.execute("SELECT id FROM empresa WHERE es_plataforma").fetchone()
        if pl is None:
            pl = con.execute("""INSERT INTO empresa (rif, razon_social, es_plataforma)
                                VALUES (%s, 'Plataforma ReciboVE', true) RETURNING id""", (RIF_PLATAFORMA,)).fetchone()
        u = con.execute("""INSERT INTO usuario (empresa_id, nombre, correo, clave_cifrada, debe_cambiar_clave)
                           VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                        (pl["id"], nombre.strip(), correo.strip().lower(), claves.cifrar_clave(clave), temporal)).fetchone()
        con.execute("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s, 'operador', %s)", (u["id"], pl["id"]))
    return {"empresa_id": str(pl["id"]), "usuario_id": str(u["id"]), "clave": clave}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Crea un operador de la plataforma")
    p.add_argument("--nombre", required=True)
    p.add_argument("--correo", required=True)
    a = p.parse_args()
    try:
        r = crear_operador(a.nombre, a.correo)
    except psycopg.Error as e:
        sys.exit(f"No se pudo crear: {e}")
    print(f"Operador creado: {a.correo}")
    print(f"Contraseña temporal (entrégala de forma segura): {r['clave']}")
