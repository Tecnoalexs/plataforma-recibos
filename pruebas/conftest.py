"""Configura una base y una carpeta de datos temporales antes de importar la aplicación."""
import os
import re
import tempfile

_CARPETA_TEMPORAL = tempfile.mkdtemp(prefix="recibos-test-")
os.environ["CARPETA_DATOS"] = _CARPETA_TEMPORAL
os.environ["ENTORNO"] = "desarrollo"
os.environ["CLAVE_SECRETA"] = "clave-de-pruebas"

import io  # noqa: E402

import pytest  # noqa: E402
from openpyxl import Workbook  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from app import bd  # noqa: E402
from app.principal import aplicacion  # noqa: E402

CSRF = re.compile(r'name="csrf" value="([^"]+)"')


def ultimo_codigo(destino: str) -> str:
    m = bd.fila("SELECT cuerpo FROM mensaje WHERE destino = ? ORDER BY rowid DESC LIMIT 1", (destino,))
    return re.search(r"\b(\d{6})\b", m["cuerpo"]).group(1)


def leer_csrf(cliente: TestClient, url: str) -> str:
    r = cliente.get(url)
    return CSRF.search(r.text).group(1)


def crear_excel(filas: list[list]) -> bytes:
    libro = Workbook()
    hoja = libro.active
    for f in filas:
        hoja.append(f)
    memoria = io.BytesIO()
    libro.save(memoria)
    return memoria.getvalue()


def registrar_y_entrar(cliente: TestClient, rif: str, correo: str, razon: str = "Empresa de Prueba, C.A.") -> None:
    tok = leer_csrf(cliente, "/registro")
    r = cliente.post("/registro", data={"csrf": tok, "rif": rif, "razon_social": razon, "direccion": "Caracas",
                                        "plan": "inicio", "nombre": "Representante Legal", "correo": correo,
                                        "clave": "ClaveSegura2026"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    tok = leer_csrf(cliente, "/ingresar")
    r = cliente.post("/ingresar", data={"csrf": tok, "correo": correo, "clave": "ClaveSegura2026"}, follow_redirects=False)
    assert r.headers["location"] == "/ingresar/codigo"
    tok = leer_csrf(cliente, "/ingresar/codigo")
    r = cliente.post("/ingresar/codigo", data={"csrf": tok, "codigo": ultimo_codigo(correo)}, follow_redirects=False)
    assert r.headers["location"] == "/empresa"


@pytest.fixture
def cliente():
    with TestClient(aplicacion) as c:
        yield c
