"""Prepara una base de datos PostgreSQL nueva para las pruebas del portal.

Necesita un PostgreSQL en marcha y un usuario con permiso para crear bases de datos:
    PRUEBAS_BD_ADMIN=postgresql://usuario:clave@localhost:5432/postgres
(por defecto: recibos_admin / admin-prueba). Si no hay PostgreSQL, las pruebas se omiten.
"""
import os
import re
import secrets
from urllib.parse import urlparse, urlunparse

ADMIN_SERVIDOR = os.getenv("PRUEBAS_BD_ADMIN", "postgresql://recibos_admin:admin-prueba@localhost:5432/postgres")
CLAVE_APP = os.getenv("PRUEBAS_CLAVE_APP", "app-prueba")
NOMBRE_BD = "recibos_prueba"


def _con_bd(url: str, bd: str, usuario: str | None = None, clave: str | None = None) -> str:
    u = urlparse(url)
    netloc = u.netloc
    if usuario:
        netloc = f"{usuario}:{clave}@{u.hostname}:{u.port or 5432}"
    return urlunparse(u._replace(netloc=netloc, path="/" + bd))


URL_ADMIN = _con_bd(ADMIN_SERVIDOR, NOMBRE_BD)
os.environ.update({
    "ENTORNO": "desarrollo", "CLAVE_SECRETA": "clave-de-pruebas", "URL_BASE": "http://testserver",
    "BD_URL_ADMIN": URL_ADMIN, "BD_URL": _con_bd(ADMIN_SERVIDOR, NOMBRE_BD, "portal_app", CLAVE_APP),
    "BD_CLAVE_APP": CLAVE_APP, "SMTP_SERVIDOR": "",
})

import psycopg  # noqa: E402
import pytest  # noqa: E402
from psycopg.rows import dict_row  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from portal.herramientas.crear_empresa import crear_empresa  # noqa: E402
from portal.herramientas.migrar import migrar  # noqa: E402

CLAVE = "Prueba2026segura"


@pytest.fixture(scope="session", autouse=True)
def base_de_datos():
    try:
        with psycopg.connect(ADMIN_SERVIDOR, autocommit=True) as con:
            con.execute(f"DROP DATABASE IF EXISTS {NOMBRE_BD}")
            con.execute(f"CREATE DATABASE {NOMBRE_BD}")
            if con.execute("SELECT 1 FROM pg_roles WHERE rolname = 'portal_app'").fetchone():
                con.execute(f"ALTER ROLE portal_app PASSWORD '{CLAVE_APP}'")
    except (psycopg.Error, OSError) as e:
        pytest.skip(f"PostgreSQL no disponible: {e}", allow_module_level=True)
    migrar(URL_ADMIN, CLAVE_APP, mostrar=False)
    yield


def admin_sql(sql: str, params=None):
    """Consulta con el dueño de las tablas (sin RLS), para preparar y revisar datos en las pruebas."""
    with psycopg.connect(URL_ADMIN, row_factory=dict_row) as con:
        cur = con.execute(sql, params)
        try:
            return cur.fetchall()
        except Exception:
            return []


def nueva_empresa(roles=("admin",), clave=CLAVE) -> dict:
    """Crea una empresa con un usuario. Devuelve sus datos y el correo."""
    sufijo = secrets.token_hex(4)
    rif = f"J-{secrets.randbelow(90_000_000) + 10_000_000}-{secrets.randbelow(10)}"
    correo = f"admin-{sufijo}@prueba.ve"
    r = crear_empresa(rif, f"Empresa {sufijo}, C.A.", "Admin Prueba", correo, clave, roles, URL_ADMIN)
    return {**r, "correo": correo, "clave": clave}


def agregar_usuario(empresa_id: str, roles=("analista",), clave=CLAVE, debe_cambiar=False, nombre="Usuario Prueba") -> str:
    from portal.acceso import claves
    correo = f"u-{secrets.token_hex(4)}@prueba.ve"
    filas = admin_sql("""INSERT INTO usuario (empresa_id, nombre, correo, clave_cifrada, debe_cambiar_clave)
                         VALUES (%s::uuid, %s, %s, %s, %s) RETURNING id""",
                      (empresa_id, nombre, correo, claves.cifrar_clave(clave), debe_cambiar))
    for rol in roles:
        admin_sql("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, %s, %s::uuid)",
                  (str(filas[0]["id"]), rol, empresa_id))
    return correo


def ultimo_correo(destino: str) -> str:
    filas = admin_sql("SELECT cuerpo FROM correo_saliente WHERE destino = %s ORDER BY id DESC LIMIT 1", (destino,))
    return filas[0]["cuerpo"] if filas else ""


def leer_csrf(cliente: TestClient, url: str) -> str:
    r = cliente.get(url, follow_redirects=True)
    return re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)


def ingresar(cliente: TestClient, correo: str, clave: str = CLAVE):
    """Hace el ingreso completo (clave + código OTP del correo). Devuelve la última respuesta."""
    tok = leer_csrf(cliente, "/ingresar")
    r = cliente.post("/ingresar", data={"csrf": tok, "correo": correo, "clave": clave}, follow_redirects=False)
    assert r.status_code == 303, r.text
    codigo = re.search(r"\b(\d{6})\b", ultimo_correo(correo)).group(1)
    return cliente.post("/ingresar/codigo", data={"csrf": tok, "codigo": codigo}, follow_redirects=False)


@pytest.fixture
def cliente():
    from portal.principal import aplicacion
    with TestClient(aplicacion) as c:
        yield c
