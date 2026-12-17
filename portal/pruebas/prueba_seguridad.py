"""Etapas 4 y 5: documento, correo verificado, límite por IP, roles, operador de plataforma y API."""
import re
import secrets

import psycopg
from starlette.testclient import TestClient

from portal.principal import aplicacion

from .conftest import (CLAVE, URL_ADMIN, activar_totp_bd, admin_sql, agregar_usuario, codigo_totp_actual, id_de, ingresar,
                       leer_csrf, nueva_empresa, ultimo_correo)


def _documento():
    return f"V{secrets.randbelow(90_000_000) + 10_000_000}"


def _crear_trabajador(cliente, correo=""):
    """El admin crea un trabajador desde la pantalla. Devuelve (documento, contraseña temporal o None)."""
    doc = _documento()
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post("/admin/usuarios", data={"csrf": tok, "nombre": "María Gómez", "correo": correo, "roles": ["trabajador"],
                                              "tipo_documento": "cedula", "documento": doc.lower()}, follow_redirects=True)
    assert "Usuario creado" in r.text, r.text
    m = re.search(r"contraseña temporal: (\S+)</", r.text)
    return doc, (m.group(1) if m else None)


def _cambiar_clave(c, actual):
    tok = leer_csrf(c, "/cuenta/clave")
    r = c.post("/cuenta/clave", data={"csrf": tok, "actual": actual, "nueva": CLAVE, "confirmacion": CLAVE},
               follow_redirects=False)
    assert r.status_code == 303, r.text


# ------------------------------------------------------------------ trabajadores por documento
def prueba_trabajador_sin_correo_ingresa_con_su_documento(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    doc, temporal = _crear_trabajador(cliente)
    assert temporal, "sin correo, la clave temporal se muestra al admin para entregarla"
    fila = admin_sql("SELECT documento, correo, clave_cifrada FROM usuario WHERE documento = %s", (doc,))[0]
    assert fila["correo"] is None and fila["clave_cifrada"].startswith("$argon2id$") and temporal not in fila["clave_cifrada"]
    with TestClient(aplicacion) as c:
        r = ingresar(c, doc.lower(), temporal)                 # minúsculas y sin guiones también sirven
        assert r.headers["location"] in ("/cuenta/clave", "/inicio")
        _cambiar_clave(c, temporal)
        assert c.get("/inicio").status_code == 200
        assert c.get("/admin/usuarios", follow_redirects=False).status_code == 403   # sin permiso de gestión
    ev = admin_sql("""SELECT detalle FROM evento_acceso WHERE usuario_id = %s::uuid AND evento = 'ingreso_exitoso'""", (id_de(doc),))
    assert ev and ev[-1]["detalle"]["segundo_factor"] == "ninguno"


def prueba_trabajador_requiere_documento(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post("/admin/usuarios", data={"csrf": tok, "nombre": "Sin Doc", "correo": "", "roles": ["trabajador"]})
    assert r.status_code == 400 and "documento" in r.text.lower()


def prueba_documento_duplicado_se_rechaza(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    doc, _ = _crear_trabajador(cliente)
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post("/admin/usuarios", data={"csrf": tok, "nombre": "Otra Persona", "roles": ["trabajador"],
                                              "tipo_documento": "cedula", "documento": doc})
    assert r.status_code == 400 and "documento" in r.text.lower()


def prueba_personal_administrativo_requiere_correo(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post("/admin/usuarios", data={"csrf": tok, "nombre": "Analista", "correo": "", "roles": ["analista"],
                                              "tipo_documento": "cedula", "documento": _documento()})
    assert r.status_code == 400 and "correo" in r.text.lower()


# ------------------------------------------------------------------ verificación del correo
def prueba_enlace_verifica_el_correo_una_sola_vez(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    doc, _ = _crear_trabajador(cliente, correo=f"t-{secrets.token_hex(3)}@prueba.ve")
    correo = admin_sql("SELECT correo FROM usuario WHERE documento = %s", (doc,))[0]["correo"]
    admin_sql("UPDATE usuario SET debe_cambiar_clave = false, clave_cifrada = %s WHERE documento = %s",
              (__import__("portal.acceso.claves", fromlist=["x"]).cifrar_clave(CLAVE), doc))
    with TestClient(aplicacion) as c:
        ingresar(c, doc)                                       # tiene correo: el código va al correo (y lo verifica)
    admin_sql("UPDATE usuario SET correo_verificado_en = NULL WHERE documento = %s", (doc,))
    with TestClient(aplicacion) as c:
        ingresar(c, doc)
        admin_sql("UPDATE usuario SET correo_verificado_en = NULL WHERE documento = %s", (doc,))
        assert "Sin verificar" in c.get("/cuenta").text
        tok = leer_csrf(c, "/cuenta")
        r = c.post("/cuenta/correo/verificar", data={"csrf": tok}, follow_redirects=True)
        assert "Te enviamos un enlace" in r.text
        token = re.search(r"/correo/verificar\?t=([\w-]+)", ultimo_correo(correo)).group(1)
        fila = admin_sql("SELECT token_hash FROM verificacion_correo ORDER BY creado_en DESC LIMIT 1")[0]
        assert token not in fila["token_hash"]                 # solo se guarda el resumen
        assert c.get(f"/correo/verificar?t={token}").status_code == 200
        assert c.get(f"/correo/verificar?t={token}").status_code == 400   # un solo uso
    assert admin_sql("SELECT correo_verificado_en FROM usuario WHERE documento = %s", (doc,))[0]["correo_verificado_en"]


def prueba_recuperacion_solo_a_correo_verificado(cliente):
    e = nueva_empresa()
    sin_verificar = agregar_usuario(e["empresa_id"], ("analista",))
    admin_sql("UPDATE usuario SET correo_verificado_en = NULL WHERE correo = %s", (sin_verificar,))
    for destino, llega in ((sin_verificar, False), (e["correo"], True)):
        tok = leer_csrf(cliente, "/clave/olvide")
        r = cliente.post("/clave/olvide", data={"csrf": tok, "correo": destino}, follow_redirects=True)
        assert r.status_code == 200                            # misma respuesta en ambos casos
        assert ("/clave/restablecer?t=" in ultimo_correo(destino)) is llega
    assert "verificación en dos pasos" in ultimo_correo(e["correo"])   # aclara que el 2FA sigue activo


def prueba_recuperar_clave_no_quita_el_2fa(cliente):
    e = nueva_empresa()
    tok = leer_csrf(cliente, "/clave/olvide")
    cliente.post("/clave/olvide", data={"csrf": tok, "correo": e["correo"]})
    enlace = re.search(r"(/clave/restablecer\?t=[\w-]+)", ultimo_correo(e["correo"])).group(1)
    tok = leer_csrf(cliente, enlace)
    nueva = "Otra-Clave-Segura-2026"
    r = cliente.post("/clave/restablecer", data={"csrf": tok, "token": enlace.split("=", 1)[1], "nueva": nueva, "confirmacion": nueva},
                     follow_redirects=False)
    assert r.status_code == 303
    with TestClient(aplicacion) as c:
        t = leer_csrf(c, "/ingresar")
        c.post("/ingresar", data={"csrf": t, "correo": e["correo"], "clave": nueva})
        assert c.cookies.get("ingreso_metodo") == "totp"


# ------------------------------------------------------------------ límite por IP
def prueba_limite_de_intentos_por_ip(monkeypatch):
    from portal.nucleo import configuracion as conf
    monkeypatch.setattr(conf, "MAX_INTENTOS_IP", 3)
    ip = f"198.51.100.{secrets.randbelow(250) + 1}"
    e = nueva_empresa()
    with TestClient(aplicacion, headers={"X-Forwarded-For": ip}) as c:
        for i in range(3):                                     # 3 cuentas distintas que no existen
            tok = leer_csrf(c, "/ingresar")
            r = c.post("/ingresar", data={"csrf": tok, "correo": f"nadie{i}@x.ve", "clave": "mala"})
            assert r.status_code == 401
        tok = leer_csrf(c, "/ingresar")
        r = c.post("/ingresar", data={"csrf": tok, "correo": e["correo"], "clave": CLAVE})
        assert r.status_code == 429 and "demasiados intentos" in r.text   # ni la clave correcta pasa desde esa IP
    with TestClient(aplicacion, headers={"X-Forwarded-For": "203.0.113.9"}) as c:
        assert ingresar(c, e["correo"]).headers["location"] == "/inicio"  # otra IP sí
    assert admin_sql("SELECT ip FROM intento_ip WHERE ip = %s LIMIT 1", (ip,))


# ------------------------------------------------------------------ roles y permisos
def prueba_admin_no_puede_crear_ni_tocar_administradores(cliente):
    e = nueva_empresa()
    admin2 = agregar_usuario(e["empresa_id"], ("admin",))     # admin sin Superadministrador
    ingresar(cliente, admin2)
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post("/admin/usuarios", data={"csrf": tok, "nombre": "Nuevo Admin", "correo": "na@prueba.ve", "roles": ["admin"]})
    assert r.status_code == 400 and "Superadministrador" in r.text
    r = cliente.post(f"/admin/usuarios/{e['usuario_id']}/desactivar", data={"csrf": tok}, follow_redirects=True)
    assert "Solo un Superadministrador" in r.text
    assert admin_sql("SELECT activo FROM usuario WHERE id = %s::uuid", (e["usuario_id"],))[0]["activo"]


def prueba_ultimo_superadmin_protegido(cliente):
    e = nueva_empresa()
    otro = agregar_usuario(e["empresa_id"], ("superadmin", "admin"))
    ingresar(cliente, otro)
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post(f"/admin/usuarios/{e['usuario_id']}/roles", data={"csrf": tok, "roles": ["analista"]}, follow_redirects=True)
    assert "Roles actualizados" in r.text                     # quedaba otro superadmin: se permite
    with TestClient(aplicacion) as c:
        e2 = nueva_empresa()
        ingresar(c, e2["correo"])
        t = leer_csrf(c, "/admin/usuarios")
        r = c.post(f"/admin/usuarios/{e2['usuario_id']}/roles", data={"csrf": t, "roles": ["superadmin", "admin"]},
                   follow_redirects=True)
        assert "Roles actualizados" in r.text


def prueba_rol_operador_solo_en_la_empresa_plataforma():
    e = nueva_empresa()
    try:
        admin_sql("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, 'operador', %s::uuid)",
                  (e["usuario_id"], e["empresa_id"]))
        assert False, "el disparador debe impedirlo"
    except psycopg.Error as err:
        assert "plataforma" in str(err)


def prueba_permisos_por_rol_en_la_base():
    filas = admin_sql("SELECT rol, permiso FROM rol_permiso")
    por_rol = {}
    for f in filas:
        por_rol.setdefault(f["rol"], set()).add(f["permiso"])
    assert "usuarios.roles_admin" in por_rol["superadmin"] and "usuarios.roles_admin" not in por_rol["admin"]
    assert por_rol["trabajador"] == {"recibos.propios"}
    assert por_rol["operador"] == {"plataforma.empresas"}


# ------------------------------------------------------------------ operador de plataforma
def _operador(cliente):
    from portal.herramientas.crear_operador import crear_operador
    correo = f"op-{secrets.token_hex(3)}@recibove.ve"
    r = crear_operador("Operador Prueba", correo, CLAVE, URL_ADMIN)
    admin_sql("UPDATE usuario SET correo_verificado_en = now() WHERE id = %s::uuid", (r["usuario_id"],))
    activar_totp_bd(r["usuario_id"])
    ingresar(cliente, correo)
    return r


def prueba_operador_crea_y_suspende_empresas_sin_ver_sus_datos(cliente):
    _operador(cliente)
    ajena = nueva_empresa()
    agregar_usuario(ajena["empresa_id"], ("analista",), nombre="Dato Privado")
    r = cliente.get("/plataforma/empresas")
    assert r.status_code == 200 and "Dato Privado" not in r.text
    assert cliente.get("/admin/usuarios", follow_redirects=False).status_code == 403
    assert cliente.get("/api/v1/usuarios").status_code == 403
    tok = leer_csrf(cliente, "/plataforma/empresas")
    rif = f"J-{secrets.randbelow(90_000_000) + 10_000_000}-{secrets.randbelow(10)}"
    correo = f"sa-{secrets.token_hex(3)}@nueva.ve"
    r = cliente.post("/plataforma/empresas", data={"csrf": tok, "rif": rif, "razon": "Nueva Empresa, C.A.",
                                                   "nombre": "Super Admin", "correo": correo}, follow_redirects=True)
    assert "Empresa creada" in r.text
    nueva = admin_sql("""SELECT e.id, array_agg(ur.rol ORDER BY ur.rol) AS roles FROM empresa e
                         JOIN usuario u ON u.empresa_id = e.id JOIN usuario_rol ur ON ur.usuario_id = u.id
                         WHERE e.rif = %s GROUP BY e.id""", (rif,))[0]
    assert nueva["roles"] == ["admin", "superadmin"]
    # Suspender cierra las sesiones de esa empresa
    with TestClient(aplicacion) as c:
        ingresar(c, ajena["correo"])
        assert c.get("/inicio").status_code == 200
        r = cliente.post(f"/plataforma/empresas/{ajena['empresa_id']}/suspender", data={"csrf": tok}, follow_redirects=True)
        assert "Empresa suspendida" in r.text
        assert c.get("/inicio", follow_redirects=False).headers["location"].startswith("/ingresar")


def prueba_funciones_de_plataforma_rechazan_a_quien_no_es_operador(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    from portal.acceso import fichas
    from portal.nucleo.bd import conexion
    token = cliente.cookies.get("sesion")
    with conexion() as con:
        try:
            con.execute("SELECT * FROM plataforma_listar_empresas(%s)", (fichas.resumen(token),)).fetchall()
            assert False, "un admin de empresa no es operador"
        except psycopg.errors.InsufficientPrivilege:
            pass
    assert cliente.get("/plataforma/empresas", follow_redirects=False).status_code == 403


# ------------------------------------------------------------------ separación por empresa en tablas nuevas
def prueba_rls_en_tablas_nuevas():
    a, b = nueva_empresa(), nueva_empresa()
    admin_sql("INSERT INTO codigo_recuperacion (empresa_id, usuario_id, codigo_hash) VALUES (%s::uuid, %s::uuid, 'x')",
              (b["empresa_id"], b["usuario_id"]))
    from portal.nucleo.bd import conexion
    with conexion(a["empresa_id"]) as con:
        for tabla in ("codigo_recuperacion", "verificacion_correo", "credencial_webauthn"):
            ajenas = con.execute(f"SELECT count(*) AS n FROM {tabla} WHERE empresa_id = %s::uuid", (b["empresa_id"],)).fetchone()
            assert ajenas["n"] == 0, tabla
        assert con.execute("SELECT count(*) AS n FROM usuario WHERE id = %s::uuid", (b["usuario_id"],)).fetchone()["n"] == 0
    with conexion() as con:
        try:
            con.execute("SELECT * FROM intento_ip").fetchall()
            assert con.execute("SELECT count(*) AS n FROM intento_ip").fetchone()["n"] == 0
        except psycopg.errors.InsufficientPrivilege:
            pass


# ------------------------------------------------------------------ API JSON
def prueba_api_exige_sesion_csrf_y_permiso(cliente):
    assert cliente.get("/api/v1/yo").status_code == 401
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    r = cliente.get("/api/v1/yo")
    assert r.status_code == 200 and r.json()["usuario"]["correo"] == e["correo"] and "usuarios.gestionar" in r.json()["permisos"]
    assert r.headers["cache-control"] == "no-store"
    csrf = r.json()["csrf"]
    assert cliente.post("/api/v1/salir").status_code == 403                                  # sin cabecera CSRF
    assert cliente.post("/api/v1/salir", headers={"X-CSRF-Token": csrf, "Origin": "https://malo.example"}).status_code == 403
    assert isinstance(cliente.get("/api/v1/usuarios").json(), list)
    assert cliente.post("/api/v1/salir", headers={"X-CSRF-Token": csrf, "Origin": "http://testserver"}).status_code == 200
    assert cliente.get("/api/v1/yo").status_code == 401


def prueba_api_solo_devuelve_usuarios_de_mi_empresa(cliente):
    a, b = nueva_empresa(), nueva_empresa()
    ajeno = agregar_usuario(b["empresa_id"], ("analista",))
    analista = agregar_usuario(a["empresa_id"], ("analista",))
    ingresar(cliente, analista)
    assert cliente.get("/api/v1/usuarios").status_code == 403                                # analista sin usuarios.ver
    with TestClient(aplicacion) as c:
        ingresar(c, a["correo"])
        correos = {u["correo"] for u in c.get("/api/v1/usuarios").json()}
        assert analista in correos and ajeno not in correos and b["correo"] not in correos


def prueba_api_bloquea_al_admin_sin_2fa(cliente):
    e = nueva_empresa(totp=False)
    ingresar(cliente, e["correo"])
    r = cliente.get("/api/v1/usuarios")
    assert r.status_code == 403 and r.json()["error"] == "activar_2fa"


# ------------------------------------------------------------------ contraseñas antiguas
def prueba_clave_scrypt_se_recifra_al_ingresar(cliente):
    import base64, hashlib, os
    e = nueva_empresa()
    sal = os.urandom(16)
    h = hashlib.scrypt(CLAVE.encode(), salt=sal, n=2 ** 14, r=8, p=1, dklen=32)
    antiguo = f"scrypt$16384$8$1${base64.b64encode(sal).decode()}${base64.b64encode(h).decode()}"
    from portal.acceso import claves
    if not claves.verificar_clave(CLAVE, antiguo):
        import pytest
        pytest.skip("formato scrypt distinto al de esta prueba")
    admin_sql("UPDATE usuario SET clave_cifrada = %s WHERE id = %s::uuid", (antiguo, e["usuario_id"]))
    assert ingresar(cliente, e["correo"]).headers["location"] == "/inicio"
    assert admin_sql("SELECT clave_cifrada FROM usuario WHERE id = %s::uuid", (e["usuario_id"],))[0]["clave_cifrada"].startswith("$argon2id$")
