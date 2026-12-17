"""Registra una empresa cliente y su primer administrador.

    python -m portal.herramientas.crear_empresa --rif J-12345678-9 --razon "Mi Empresa, C.A." \
        --nombre "Ana Pérez" --correo ana@miempresa.com

Muestra una contraseña temporal; el administrador deberá cambiarla en su primer ingreso.
Usa BD_URL_ADMIN porque la empresa todavía no existe (la aplicación no podría crearla con RLS).
"""
from __future__ import annotations

import argparse
import re
import sys

import psycopg
from psycopg.rows import dict_row

from ..acceso import claves
from ..nucleo import configuracion


def crear_empresa(rif: str, razon_social: str, nombre: str, correo: str, clave: str | None = None,
                  roles: tuple[str, ...] = ("superadmin", "admin"), url_admin: str | None = None) -> dict:
    """Crea la empresa y su administrador. Sin `clave`, genera una temporal y obliga a cambiarla."""
    rif = rif.strip().upper()
    if not re.fullmatch(r"[JGVEPC]-\d{8}-\d", rif):
        raise ValueError("RIF inválido. Formato: J-12345678-9")
    temporal = clave is None
    clave = clave or claves.clave_temporal()
    if "admin" in roles and "superadmin" not in roles:   # el primer administrador de una empresa es su Superadministrador
        roles = ("superadmin",) + tuple(roles)
    with psycopg.connect(url_admin or configuracion.BD_URL_ADMIN, row_factory=dict_row) as con:
        empresa = con.execute("INSERT INTO empresa (rif, razon_social) VALUES (%s, %s) RETURNING id",
                              (rif, razon_social.strip())).fetchone()["id"]
        usuario = con.execute(
            """INSERT INTO usuario (empresa_id, nombre, correo, clave_cifrada, debe_cambiar_clave)
               VALUES (%s::uuid, %s, %s, %s, %s) RETURNING id""",
            (str(empresa), nombre.strip(), correo.strip().lower(), claves.cifrar_clave(clave), temporal)).fetchone()["id"]
        for rol in roles:
            con.execute("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, %s, %s::uuid)",
                        (str(usuario), rol, str(empresa)))
    return {"empresa_id": str(empresa), "usuario_id": str(usuario), "clave": clave}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Registra una empresa y su administrador")
    p.add_argument("--rif", required=True)
    p.add_argument("--razon", required=True, help="Razón social")
    p.add_argument("--nombre", required=True, help="Nombre del administrador")
    p.add_argument("--correo", required=True, help="Correo del administrador")
    a = p.parse_args()
    try:
        r = crear_empresa(a.rif, a.razon, a.nombre, a.correo)
    except (ValueError, psycopg.Error) as e:
        sys.exit(f"No se pudo crear: {e}")
    print(f"Empresa creada. Administrador: {a.correo}")
    print(f"Contraseña temporal (entrégala de forma segura; se cambia en el primer ingreso): {r['clave']}")
