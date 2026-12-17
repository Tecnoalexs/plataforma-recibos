"""Administración de usuarios, roles y aislamiento entre empresas (Row-Level Security)."""
import re

import psycopg
import pytest
from psycopg.rows import dict_row
from starlette.testclient import TestClient

from portal.nucleo import configuracion

from .conftest import CLAVE, admin_sql, agregar_usuario, ingresar, leer_csrf, nueva_empresa, ultimo_correo


def prueba_crear_usuario_con_clave_temporal(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post("/admin/usuarios", data={"csrf": tok, "nombre": "Luis Pérez", "correo": "Luis.Perez@Prueba.ve",
                                              "roles": ["analista", "firmante"]})
    assert "Usuario creado" in r.text
    temporal = re.search(r"contraseña temporal: (\S+)", ultimo_correo("luis.perez@prueba.ve")).group(1)
    with TestClient(cliente.app) as luis:
        assert ingresar(luis, "luis.perez@prueba.ve", temporal).headers["location"] == "/cuenta/clave"
    roles = {f["rol"] for f in admin_sql("""SELECT rol FROM usuario_rol WHERE usuario_id =
                                             (SELECT id FROM usuario WHERE correo = 'luis.perez@prueba.ve')""")}
    assert roles == {"analista", "firmante"}
    # Correo repetido
    r = cliente.post("/admin/usuarios", data={"csrf": tok, "nombre": "Otro", "correo": "luis.perez@prueba.ve", "roles": "analista"})
    assert r.status_code == 400 and "ya tiene una cuenta" in r.text


def prueba_analista_no_administra(cliente):
    e = nueva_empresa()
    analista = agregar_usuario(e["empresa_id"], ("analista",))
    ingresar(cliente, analista)
    assert cliente.get("/admin/usuarios").status_code == 403
    assert cliente.get("/admin/actividad").status_code == 403
    assert "Usuarios" not in cliente.get("/inicio").text


def prueba_desactivar_cierra_sus_sesiones(cliente):
    e = nueva_empresa()
    otro = agregar_usuario(e["empresa_id"])
    with TestClient(cliente.app) as c_otro:
        ingresar(c_otro, otro)
        ingresar(cliente, e["correo"])
        uid = admin_sql("SELECT id FROM usuario WHERE correo = %s", (otro,))[0]["id"]
        tok = leer_csrf(cliente, "/admin/usuarios")
        cliente.post(f"/admin/usuarios/{uid}/desactivar", data={"csrf": tok})
        assert c_otro.get("/inicio", follow_redirects=False).headers["location"] == "/ingresar"


def prueba_no_puede_quitarse_admin_ni_desactivarse(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post(f"/admin/usuarios/{e['usuario_id']}/roles", data={"csrf": tok, "roles": "analista"})
    assert "No puedes quitarte el rol de administrador" in r.text
    r = cliente.post(f"/admin/usuarios/{e['usuario_id']}/desactivar", data={"csrf": tok})
    assert "No puedes desactivar tu propio usuario" in r.text


def prueba_admin_no_toca_usuarios_de_otra_empresa(cliente):
    a, b = nueva_empresa(), nueva_empresa()
    victima = agregar_usuario(b["empresa_id"])
    vid = admin_sql("SELECT id FROM usuario WHERE correo = %s", (victima,))[0]["id"]
    ingresar(cliente, a["correo"])
    assert victima not in cliente.get("/admin/usuarios").text
    tok = leer_csrf(cliente, "/admin/usuarios")
    for accion in ("desactivar", "desbloquear"):
        r = cliente.post(f"/admin/usuarios/{vid}/{accion}", data={"csrf": tok})
        assert "Usuario no encontrado" in r.text
    r = cliente.post(f"/admin/usuarios/{vid}/roles", data={"csrf": tok, "roles": "admin"})
    assert "Usuario no encontrado" in r.text
    assert admin_sql("SELECT activo FROM usuario WHERE id = %s::uuid", (str(vid),))[0]["activo"] is True
    assert cliente.post("/admin/usuarios/no-es-uuid/desactivar", data={"csrf": tok}).status_code in (200, 303)


def prueba_rls_en_la_base_de_datos():
    """Directo contra PostgreSQL con el rol de la aplicación: la base misma impide mezclar empresas."""
    a, b = nueva_empresa(), nueva_empresa()
    with psycopg.connect(configuracion.BD_URL, row_factory=dict_row) as con:
        # Sin empresa declarada no se ve ningún usuario
        assert con.execute("SELECT count(*) AS n FROM usuario").fetchone()["n"] == 0
    with psycopg.connect(configuracion.BD_URL, row_factory=dict_row) as con:
        con.execute("SELECT set_config('app.empresa_id', %s, true)", (a["empresa_id"],))
        correos = {f["correo"] for f in con.execute("SELECT correo FROM usuario").fetchall()}
        assert correos == {a["correo"]}
    with pytest.raises(psycopg.Error):
        with psycopg.connect(configuracion.BD_URL) as con:
            con.execute("SELECT set_config('app.empresa_id', %s, true)", (a["empresa_id"],))
            con.execute("UPDATE usuario SET activo = false WHERE id = %s::uuid RETURNING id", (b["usuario_id"],))
            con.execute("INSERT INTO usuario (empresa_id, nombre, correo, clave_cifrada) VALUES (%s::uuid, 'Intruso', 'i@x.ve', 'x')",
                        (b["empresa_id"],))
    with pytest.raises(psycopg.Error):
        with psycopg.connect(configuracion.BD_URL) as con:
            con.execute("DELETE FROM evento_acceso")
    assert admin_sql("SELECT activo FROM usuario WHERE id = %s::uuid", (b["usuario_id"],))[0]["activo"] is True


def prueba_actividad_solo_de_mi_empresa(cliente):
    a, b = nueva_empresa(), nueva_empresa()
    ingresar(cliente, b["correo"])
    with TestClient(cliente.app) as c:
        ingresar(c, a["correo"])
        pagina = c.get("/admin/actividad").text
        assert "Ingresó" in pagina and b["correo"] not in pagina


def prueba_contraseñas_nunca_en_claro(cliente):
    e = nueva_empresa()
    filas = admin_sql("SELECT clave_cifrada FROM usuario WHERE correo = %s", (e["correo"],))
    assert CLAVE not in filas[0]["clave_cifrada"] and filas[0]["clave_cifrada"].startswith("$argon2id$")
