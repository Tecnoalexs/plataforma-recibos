"""Ingreso con contraseña + código OTP, bloqueo por intentos y mensajes que no revelan cuentas."""
import re

from .conftest import CLAVE, admin_sql, agregar_usuario, ingresar, leer_csrf, nueva_empresa, ultimo_correo


def _intentar(cliente, correo, clave):
    tok = leer_csrf(cliente, "/ingresar")
    return cliente.post("/ingresar", data={"csrf": tok, "correo": correo, "clave": clave}, follow_redirects=False)


def prueba_ingreso_completo(cliente):
    e = nueva_empresa()
    r = ingresar(cliente, e["correo"])
    assert r.status_code == 303 and r.headers["location"] == "/inicio"
    assert "sesion=" in r.headers["set-cookie"] and "HttpOnly" in r.headers["set-cookie"]
    pagina = cliente.get("/inicio")
    assert pagina.status_code == 200 and "Admin" in pagina.text
    # En la base no queda el token de la sesión, solo su resumen
    token = cliente.cookies.get("sesion")
    assert not admin_sql("SELECT 1 FROM sesion WHERE token_hash = %s", (token,))
    evento = admin_sql("SELECT evento FROM evento_acceso WHERE correo = %s ORDER BY id DESC LIMIT 1", (e["correo"],))
    assert evento[0]["evento"] == "ingreso_exitoso"


def prueba_correo_desconocido_y_clave_incorrecta_dan_el_mismo_mensaje(cliente):
    e = nueva_empresa()
    r1 = _intentar(cliente, "nadie@noexiste.ve", "Cualquiera2026")
    r2 = _intentar(cliente, e["correo"], "Equivocada2026")
    mensaje = re.compile(r'<div class="alerta error"[^>]*>([^<]+)</div>')
    assert r1.status_code == r2.status_code == 401
    assert mensaje.search(r1.text).group(1) == mensaje.search(r2.text).group(1)
    assert admin_sql("SELECT 1 FROM evento_acceso WHERE correo = 'nadie@noexiste.ve' AND empresa_id IS NULL")


def prueba_bloqueo_tras_5_intentos_y_desbloqueo(cliente):
    e = nueva_empresa()
    victima = agregar_usuario(e["empresa_id"])
    for _ in range(5):
        _intentar(cliente, victima, "Equivocada2026")
    fila = admin_sql("SELECT intentos_fallidos, bloqueado_hasta FROM usuario WHERE correo = %s", (victima,))[0]
    assert fila["intentos_fallidos"] == 5 and fila["bloqueado_hasta"] is not None
    # Bloqueada: ni con la clave correcta entra
    assert _intentar(cliente, victima, CLAVE).status_code == 401
    # El administrador la desbloquea
    ingresar(cliente, e["correo"])
    uid = admin_sql("SELECT id FROM usuario WHERE correo = %s", (victima,))[0]["id"]
    tok = leer_csrf(cliente, "/admin/usuarios")
    assert "Bloqueado" in cliente.get("/admin/usuarios").text
    r = cliente.post(f"/admin/usuarios/{uid}/desbloquear", data={"csrf": tok})
    assert "Cuenta desbloqueada" in r.text
    with __import__("starlette.testclient", fromlist=["TestClient"]).TestClient(cliente.app) as otro:
        assert ingresar(otro, victima).headers["location"] == "/inicio"


def prueba_bloqueo_vencido_permite_entrar(cliente):
    e = nueva_empresa()
    for _ in range(5):
        _intentar(cliente, e["correo"], "Equivocada2026")
    admin_sql("UPDATE usuario SET bloqueado_hasta = now() - interval '1 minute' WHERE correo = %s", (e["correo"],))
    assert ingresar(cliente, e["correo"]).headers["location"] == "/inicio"
    assert admin_sql("SELECT intentos_fallidos FROM usuario WHERE correo = %s", (e["correo"],))[0]["intentos_fallidos"] == 0


def prueba_codigo_incorrecto_tres_veces_anula_el_ingreso(cliente):
    e = nueva_empresa(totp=False)   # código por correo
    tok = leer_csrf(cliente, "/ingresar")
    cliente.post("/ingresar", data={"csrf": tok, "correo": e["correo"], "clave": CLAVE})
    codigo = re.search(r"\b(\d{6})\b", ultimo_correo(e["correo"])).group(1)
    malo = "000000" if codigo != "000000" else "111111"
    r = cliente.post("/ingresar/codigo", data={"csrf": tok, "codigo": malo})
    assert "Te quedan 2 intentos" in r.text
    cliente.post("/ingresar/codigo", data={"csrf": tok, "codigo": malo})
    r = cliente.post("/ingresar/codigo", data={"csrf": tok, "codigo": malo}, follow_redirects=False)
    assert r.headers["location"] == "/ingresar"
    # Ni el código correcto sirve ya
    r = cliente.post("/ingresar/codigo", data={"csrf": tok, "codigo": codigo}, follow_redirects=False)
    assert r.headers["location"] == "/ingresar"


def prueba_codigo_vencido(cliente):
    e = nueva_empresa(totp=False)   # código por correo
    tok = leer_csrf(cliente, "/ingresar")
    cliente.post("/ingresar", data={"csrf": tok, "correo": e["correo"], "clave": CLAVE})
    codigo = re.search(r"\b(\d{6})\b", ultimo_correo(e["correo"])).group(1)
    admin_sql("""UPDATE codigo_otp SET expira_en = now() - interval '1 second'
                 WHERE usuario_id = (SELECT id FROM usuario WHERE correo = %s)""", (e["correo"],))
    r = cliente.post("/ingresar/codigo", data={"csrf": tok, "codigo": codigo}, follow_redirects=False)
    assert r.headers["location"] == "/ingresar"


def prueba_codigo_guardado_solo_como_resumen(cliente):
    e = nueva_empresa(totp=False)   # código por correo
    tok = leer_csrf(cliente, "/ingresar")
    cliente.post("/ingresar", data={"csrf": tok, "correo": e["correo"], "clave": CLAVE})
    codigo = re.search(r"\b(\d{6})\b", ultimo_correo(e["correo"])).group(1)
    fila = admin_sql("""SELECT codigo_hash, ficha_hash FROM codigo_otp
                        WHERE usuario_id = (SELECT id FROM usuario WHERE correo = %s)""", (e["correo"],))[0]
    assert codigo not in fila["codigo_hash"] and len(fila["codigo_hash"].strip()) == 64


def prueba_usuario_desactivado_no_entra(cliente):
    e = nueva_empresa()
    otro = agregar_usuario(e["empresa_id"])
    admin_sql("UPDATE usuario SET activo = false WHERE correo = %s", (otro,))
    assert _intentar(cliente, otro, CLAVE).status_code == 401


def prueba_sin_csrf_se_rechaza(cliente):
    r = cliente.post("/ingresar", data={"correo": "a@b.ve", "clave": "x"})
    assert r.status_code == 403
