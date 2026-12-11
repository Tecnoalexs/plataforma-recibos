"""Acceso a datos.

El prototipo usa SQLite (incluido en Python) para que corra sin instalar nada.
Toda consulta sobre datos de una empresa pasa por `FiltroEmpresa`, que agrega
`empresa_id` obligatoriamente: es el equivalente en aplicación de la
Row-Level Security que se usará en PostgreSQL.
"""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import configuracion

_ruta_bd: Path = configuracion.RUTA_BD


def configurar(path: Path | str) -> None:
    """Permite a las pruebas usar una base aislada."""
    global _ruta_bd
    _ruta_bd = Path(path)


def nuevo_id() -> str:
    return uuid.uuid4().hex


def ahora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _conectar() -> sqlite3.Connection:
    _ruta_bd.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(_ruta_bd, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA journal_mode = WAL")
    return con


def inicializar() -> None:
    esquema = (Path(__file__).parent / "esquema.sql").read_text(encoding="utf-8")
    with _conectar() as con:
        con.executescript(esquema)


@contextmanager
def transaccion() -> Iterator[sqlite3.Connection]:
    con = _conectar()
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def filas(sql: str, params: tuple | dict = ()) -> list[dict[str, Any]]:
    with transaccion() as con:
        return [dict(r) for r in con.execute(sql, params).fetchall()]


def fila(sql: str, params: tuple | dict = ()) -> dict[str, Any] | None:
    with transaccion() as con:
        r = con.execute(sql, params).fetchone()
        return dict(r) if r else None


def ejecutar(sql: str, params: tuple | dict = ()) -> None:
    with transaccion() as con:
        con.execute(sql, params)


def insertar(con: sqlite3.Connection, tabla: str, datos: dict[str, Any]) -> None:
    cols = ", ".join(datos)
    marcas = ", ".join(f":{c}" for c in datos)
    con.execute(f"INSERT INTO {tabla} ({cols}) VALUES ({marcas})", datos)


class FiltroEmpresa:
    """Consultas siempre filtradas por la empresa de la sesión."""

    def __init__(self, empresa_id: str):
        if not empresa_id:
            raise ValueError("empresa_id requerido")
        self.empresa_id = empresa_id

    def filas(self, sql: str, params: dict | None = None) -> list[dict[str, Any]]:
        if ":empresa_id" not in sql:
            raise ValueError("Consulta sin filtro de empresa")
        return filas(sql, {**(params or {}), "empresa_id": self.empresa_id})

    def fila(self, sql: str, params: dict | None = None) -> dict[str, Any] | None:
        if ":empresa_id" not in sql:
            raise ValueError("Consulta sin filtro de empresa")
        return fila(sql, {**(params or {}), "empresa_id": self.empresa_id})

    def obtener(self, tabla: str, id_: str) -> dict[str, Any] | None:
        return self.fila(f"SELECT * FROM {tabla} WHERE id = :id AND empresa_id = :empresa_id", {"id": id_})
