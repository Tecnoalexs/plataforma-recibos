"""Conexión a PostgreSQL.

Uso:
    with conexion(empresa_id) as con:
        fila = con.execute("SELECT * FROM usuario WHERE id = %s", (id_usuario,)).fetchone()

Al pasar `empresa_id`, la transacción declara `app.empresa_id` y la Row-Level Security
de PostgreSQL filtra todas las tablas por esa empresa. Sin `empresa_id`, la aplicación
no ve ninguna fila de las tablas protegidas: solo puede usar las funciones `acceso_*`.

Al salir del bloque `with` se confirma la transacción (COMMIT); si ocurre un error,
se deshace (ROLLBACK).
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

import psycopg
from psycopg.rows import dict_row

from . import configuracion


@contextmanager
def conexion(empresa_id=None, url: str | None = None) -> Iterator[psycopg.Connection]:
    with psycopg.connect(url or configuracion.BD_URL, row_factory=dict_row) as con:
        if empresa_id is not None:
            # true = vale solo para esta transacción
            con.execute("SELECT set_config('app.empresa_id', %s, true)", (str(empresa_id),))
        yield con
