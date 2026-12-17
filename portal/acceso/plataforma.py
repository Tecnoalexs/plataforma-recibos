"""Operador de la plataforma: crea, suspende y reactiva empresas.

El operador vive en una empresa especial (`es_plataforma`). Por la Row-Level Security no puede
leer nada de las demás empresas. Las acciones sobre empresas pasan por funciones `plataforma_*`
de PostgreSQL que **verifican el token de su sesión dentro de la base de datos** (sesión abierta,
rol operador y autenticador activado) y que solo devuelven datos de registro: RIF, razón social,
estado y cantidad de usuarios. Nunca nombres de trabajadores, nóminas ni recibos.
"""
from __future__ import annotations

import re

import psycopg

from ..nucleo import configuracion as conf
from ..nucleo.bd import conexion
from . import claves, correo, fichas
from .servicio import ErrorAcceso, ErrorValidacion, Sesion, _normalizar_correo


def _token_hash(sesion: Sesion) -> str:
    return fichas.resumen(sesion.token)


def listar_empresas(sesion: Sesion) -> list[dict]:
    with conexion() as con:
        return con.execute("SELECT * FROM plataforma_listar_empresas(%s)", (_token_hash(sesion),)).fetchall()


def crear_empresa(sesion: Sesion, rif: str, razon: str, nombre: str, correo_: str) -> str:
    """Registra la empresa y su primer Superadministrador. Devuelve la clave temporal (también va por correo)."""
    rif = (rif or "").strip().upper()
    razon, nombre, correo_ = (razon or "").strip(), (nombre or "").strip(), _normalizar_correo(correo_)
    errores = []
    if not re.fullmatch(r"[JGVEPC]-\d{8}-\d", rif):
        errores.append("RIF inválido. Formato: J-12345678-9")
    if len(razon) < 3:
        errores.append("Escribe la razón social.")
    if len(nombre) < 3:
        errores.append("Escribe el nombre del Superadministrador.")
    if "@" not in correo_ or "." not in correo_.split("@")[-1]:
        errores.append("El correo del Superadministrador no es válido.")
    if errores:
        raise ErrorValidacion(errores)
    temporal = claves.clave_temporal()
    try:
        with conexion() as con:
            con.execute("SELECT * FROM plataforma_crear_empresa(%s, %s, %s, %s, %s, %s)",
                        (_token_hash(sesion), rif, razon, nombre, correo_, claves.cifrar_clave(temporal)))
            correo.enviar(con, correo_, "Tu empresa ya está en ReciboVE",
                          f"Hola {nombre}:\n\nRegistramos a {razon} y eres su Superadministrador.\n\n"
                          f"Entra en {conf.URL_BASE}/ingresar con tu correo y esta contraseña temporal: {temporal}\n"
                          "Te pediremos cambiarla y activar la verificación en dos pasos con una aplicación autenticadora.")
    except psycopg.errors.UniqueViolation as e:
        raise ErrorValidacion(["Ese RIF ya está registrado." if "rif" in str(e) else "Ese correo ya tiene una cuenta."])
    except psycopg.errors.InsufficientPrivilege:
        raise ErrorAcceso("Tu sesión de operador no es válida. Vuelve a ingresar.")
    return temporal


def cambiar_estado_empresa(sesion: Sesion, empresa_id: str, activa: bool) -> None:
    try:
        with conexion() as con:
            con.execute("SELECT plataforma_cambiar_estado_empresa(%s, %s::uuid, %s)", (_token_hash(sesion), empresa_id, activa))
    except psycopg.errors.InsufficientPrivilege:
        raise ErrorAcceso("Tu sesión de operador no es válida. Vuelve a ingresar.")
    except (psycopg.errors.NoDataFound, psycopg.errors.InvalidTextRepresentation):
        raise ErrorAcceso("Empresa no encontrada.")
