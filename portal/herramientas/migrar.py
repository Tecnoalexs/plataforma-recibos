"""Aplica las migraciones SQL pendientes de portal/migraciones/ en orden.

    python -m portal.herramientas.migrar

Usa BD_URL_ADMIN (dueño de las tablas). Crea el rol `portal_app` si no existe, con la clave
de BD_CLAVE_APP. Cada archivo se aplica en su propia transacción y queda anotado en la tabla
`esquema_migraciones`, así nunca se aplica dos veces.
"""
from __future__ import annotations

import os
import sys

import psycopg

from ..nucleo import configuracion

CARPETA = configuracion.CARPETA_PORTAL / "migraciones"


def _literal(texto: str) -> str:
    return "'" + texto.replace("'", "''") + "'"


def migrar(url_admin: str | None = None, clave_app: str | None = None, mostrar: bool = True) -> list[str]:
    url_admin = url_admin or configuracion.BD_URL_ADMIN
    clave_app = clave_app or os.getenv("BD_CLAVE_APP", "cambiar-clave-app")
    with psycopg.connect(url_admin, autocommit=True) as con:
        if con.execute("SELECT 1 FROM pg_roles WHERE rolname = 'portal_app'").fetchone() is None:
            con.execute(f"CREATE ROLE portal_app LOGIN PASSWORD {_literal(clave_app)}")
            if mostrar:
                print("Rol portal_app creado.")
        con.execute("""CREATE TABLE IF NOT EXISTS esquema_migraciones (
                         version text PRIMARY KEY, aplicada_en timestamptz NOT NULL DEFAULT now())""")
        aplicadas = {f[0] for f in con.execute("SELECT version FROM esquema_migraciones").fetchall()}
    nuevas = []
    for archivo in sorted(CARPETA.glob("*.sql")):
        version = archivo.stem
        if version in aplicadas:
            continue
        with psycopg.connect(url_admin) as con:
            con.execute(archivo.read_text(encoding="utf-8"))
            con.execute("INSERT INTO esquema_migraciones (version) VALUES (%s)", (version,))
        nuevas.append(version)
        if mostrar:
            print(f"Migración aplicada: {version}")
    if mostrar and not nuevas:
        print("La base de datos ya está al día.")
    return nuevas


if __name__ == "__main__":
    try:
        migrar()
    except psycopg.Error as e:
        sys.exit(f"Error al migrar: {e}")
