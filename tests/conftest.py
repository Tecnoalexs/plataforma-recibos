"""Configura una base y una carpeta de datos temporales antes de importar la aplicación."""
import os
import re
import tempfile

_TMP = tempfile.mkdtemp(prefix="recibos-test-")
os.environ["DATA_DIR"] = _TMP
os.environ["APP_ENV"] = "dev"
os.environ["SECRET_KEY"] = "clave-de-pruebas"

import io  # noqa: E402

import pytest  # noqa: E402
from openpyxl import Workbook  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from app import db  # noqa: E402
from app.main import app  # noqa: E402

CSRF = re.compile(r'name="csrf" value="([^"]+)"')


def ultimo_codigo(destino: str) -> str:
    m = db.fila("SELECT cuerpo FROM mensaje WHERE destino = ? ORDER BY rowid DESC LIMIT 1", (destino,))
    return re.search(r"\b(\d{6})\b", m["cuerpo"]).group(1)


def csrf(cliente: TestClient, url: str) -> str:
    r = cliente.get(url)
    return CSRF.search(r.text).group(1)


def xlsx(filas: list[list]) -> bytes:
    wb = Workbook()
    ws = wb.active
    for f in filas:
        ws.append(f)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def registrar_y_entrar(cliente: TestClient, rif: str, correo: str, razon: str = "Empresa de Prueba, C.A.") -> None:
    tok = csrf(cliente, "/registro")
    r = cliente.post("/registro", data={"csrf": tok, "rif": rif, "razon_social": razon, "direccion": "Caracas",
                                        "plan": "inicio", "nombre": "Representante Legal", "correo": correo,
                                        "clave": "ClaveSegura2026"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    tok = csrf(cliente, "/login")
    r = cliente.post("/login", data={"csrf": tok, "correo": correo, "clave": "ClaveSegura2026"}, follow_redirects=False)
    assert r.headers["location"] == "/login/codigo"
    tok = csrf(cliente, "/login/codigo")
    r = cliente.post("/login/codigo", data={"csrf": tok, "codigo": ultimo_codigo(correo)}, follow_redirects=False)
    assert r.headers["location"] == "/app"


@pytest.fixture
def cliente():
    with TestClient(app) as c:
        yield c
