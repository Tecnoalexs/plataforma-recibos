"""Verificación en dos pasos (TOTP), códigos de recuperación y 2FA obligatorio por rol."""
import base64
import re

from portal.acceso import totp

from .conftest import (CLAVE, activar_totp_bd, admin_sql, agregar_usuario, codigo_totp_actual, id_de, ingresar,
                       leer_csrf, nueva_empresa, ultimo_correo)


# ------------------------------------------------------------------ algoritmo
def prueba_totp_vectores_rfc6238():
    secreto = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    for t, esperado in [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")]:
        assert totp.codigo_para_paso(secreto, t // 30) == esperado


def prueba_totp_ventana_y_anti_repeticion():
    s = totp.nuevo_secreto()
    ahora = 1_800_000_000
    codigo = totp.codigo_para_paso(s, totp.paso_actual(ahora))
    paso = totp.verificar(s, codigo, None, ahora)
    assert paso == totp.paso_actual(ahora)
    assert totp.verificar(s, codigo, paso, ahora) is None                 # el mismo código no sirve dos veces
    anterior = totp.codigo_para_paso(s, totp.paso_actual(ahora) - 1)
    assert totp.verificar(s, anterior, None, ahora) is not None            # 30 s de desfase: se acepta
    viejo = totp.codigo_para_paso(s, totp.paso_actual(ahora) - 3)
    assert totp.verificar(s, viejo, None, ahora) is None                   # 90 s: no


def prueba_secreto_cifrado_y_atado_al_usuario():
    s = totp.nuevo_secreto()
    guardado = totp.cifrar_secreto(s, "usuario-a")
    assert s not in guardado and totp.descifrar_secreto(guardado, "usuario-a") == s
    try:
        totp.descifrar_secreto(guardado, "usuario-b")
        assert False, "un secreto copiado a otro usuario no debe descifrarse"
    except Exception:
        pass


def prueba_uri_compatible_con_autenticadores():
    u = totp.uri("JBSWY3DPEHPK3PXP", "ana@empresa.com")
    assert u.startswith("otpauth://totp/ReciboVE:ana@empresa.com?") and "issuer=ReciboVE" in u
    assert "digits=6" in u and "period=30" in u and "algorithm=SHA1" in u


# ------------------------------------------------------------------ activación obligatoria
def _activar_desde_la_pantalla(cliente):
    tok = leer_csrf(cliente, "/cuenta/2fa")
    r = cliente.post("/cuenta/2fa", data={"csrf": tok})
    assert r.status_code == 200 and 'src="data:image/svg+xml' in r.text      # QR sin JavaScript
    secreto = re.search(r'class="mono clave-totp">([A-Z2-7 ]+)<', r.text).group(1).replace(" ", "")
    codigo = totp.codigo_para_paso(secreto, totp.paso_actual())
    r = cliente.post("/cuenta/2fa/activar", data={"csrf": tok, "codigo": codigo})
    assert r.status_code == 200
    return secreto, re.findall(r"<li>([A-Z0-9]{5}-[A-Z0-9]{5})</li>", r.text)


def prueba_admin_debe_activar_2fa_antes_de_usar_el_portal(cliente):
    e = nueva_empresa(totp=False)
    r = ingresar(cliente, e["correo"])            # primera vez: código por correo
    assert r.headers["location"] == "/inicio"
    for pantalla in ("/inicio", "/admin/usuarios", "/cuenta"):
        r = cliente.get(pantalla, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/cuenta/2fa"
    secreto, codigos = _activar_desde_la_pantalla(cliente)
    assert len(codigos) == 10 and len(set(codigos)) == 10
    assert cliente.get("/admin/usuarios").status_code == 200
    fila = admin_sql("SELECT totp_secreto, totp_activado_en FROM usuario WHERE id = %s::uuid", (e["usuario_id"],))[0]
    assert fila["totp_activado_en"] and secreto not in fila["totp_secreto"]  # cifrado en la base
    guardados = admin_sql("SELECT codigo_hash FROM codigo_recuperacion WHERE usuario_id = %s::uuid", (e["usuario_id"],))
    assert len(guardados) == 10 and all(c.replace("-", "") not in g["codigo_hash"] for c in codigos for g in guardados)


def prueba_ingreso_con_totp_no_envia_correo_y_rechaza_repeticion(cliente):
    e = nueva_empresa()
    antes = ultimo_correo(e["correo"])
    tok = leer_csrf(cliente, "/ingresar")
    r = cliente.post("/ingresar", data={"csrf": tok, "correo": e["correo"], "clave": CLAVE}, follow_redirects=False)
    assert r.headers["location"] == "/ingresar/codigo" and cliente.cookies.get("ingreso_metodo") == "totp"
    assert ultimo_correo(e["correo"]) == antes                               # no se envió código por correo
    assert "aplicación autenticadora" in cliente.get("/ingresar/codigo").text
    codigo = codigo_totp_actual(e["usuario_id"])
    r = cliente.post("/ingresar/codigo", data={"csrf": tok, "codigo": codigo}, follow_redirects=False)
    assert r.headers["location"] == "/inicio"
    # Otro navegador con el mismo código (visto por encima del hombro) no entra
    from starlette.testclient import TestClient
    from portal.principal import aplicacion
    with TestClient(aplicacion) as otro:
        t2 = leer_csrf(otro, "/ingresar")
        otro.post("/ingresar", data={"csrf": t2, "correo": e["correo"], "clave": CLAVE})
        r = otro.post("/ingresar/codigo", data={"csrf": t2, "codigo": codigo}, follow_redirects=False)
        assert r.status_code == 401 and "Código incorrecto" in r.text


def prueba_codigo_de_recuperacion_sirve_una_sola_vez(cliente):
    e = nueva_empresa(totp=False)
    ingresar(cliente, e["correo"])
    _, codigos = _activar_desde_la_pantalla(cliente)
    from starlette.testclient import TestClient
    from portal.principal import aplicacion
    for intento, esperado in ((1, 303), (2, 401)):
        with TestClient(aplicacion) as c:
            tok = leer_csrf(c, "/ingresar")
            c.post("/ingresar", data={"csrf": tok, "correo": e["correo"], "clave": CLAVE})
            r = c.post("/ingresar/codigo", data={"csrf": tok, "codigo": codigos[0].lower()}, follow_redirects=False)
            assert r.status_code == esperado, intento
    assert "Te quedan 9" in ultimo_correo(e["correo"])
    assert admin_sql("SELECT 1 FROM evento_acceso WHERE usuario_id = %s::uuid AND evento = 'codigo_recuperacion_usado'",
                     (e["usuario_id"],))


def prueba_admin_no_puede_desactivar_su_2fa(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    tok = leer_csrf(cliente, "/cuenta/2fa")
    r = cliente.post("/cuenta/2fa/desactivar", data={"csrf": tok, "clave": CLAVE, "codigo": codigo_totp_actual(e["usuario_id"])},
                     follow_redirects=True)
    assert "no se puede desactivar" in r.text
    assert admin_sql("SELECT totp_activado_en FROM usuario WHERE id = %s::uuid", (e["usuario_id"],))[0]["totp_activado_en"]


def prueba_trabajador_activa_y_desactiva_su_2fa_opcional(cliente):
    e = nueva_empresa()
    analista = agregar_usuario(e["empresa_id"], ("analista",))
    ingresar(cliente, analista)
    assert cliente.get("/inicio").status_code == 200                       # no está obligado
    _activar_desde_la_pantalla(cliente)
    tok = leer_csrf(cliente, "/cuenta/2fa")
    r = cliente.post("/cuenta/2fa/desactivar", data={"csrf": tok, "clave": CLAVE, "codigo": codigo_totp_actual(id_de(analista))},
                     follow_redirects=True)
    assert "Desactivaste" in r.text
    assert admin_sql("SELECT count(*) AS n FROM codigo_recuperacion WHERE usuario_id = %s::uuid", (id_de(analista),))[0]["n"] == 0


def prueba_admin_restablece_el_2fa_de_quien_perdio_el_telefono(cliente):
    e = nueva_empresa()
    analista = agregar_usuario(e["empresa_id"], ("analista",), totp=True)
    ingresar(cliente, e["correo"])
    tok = leer_csrf(cliente, "/admin/usuarios")
    r = cliente.post(f"/admin/usuarios/{id_de(analista)}/restablecer-2fa", data={"csrf": tok}, follow_redirects=True)
    assert "restablecida" in r.text
    from starlette.testclient import TestClient
    from portal.principal import aplicacion
    with TestClient(aplicacion) as c:                                       # ahora vuelve al código por correo
        t = leer_csrf(c, "/ingresar")
        c.post("/ingresar", data={"csrf": t, "correo": analista, "clave": CLAVE})
        assert c.cookies.get("ingreso_metodo") == "correo"


def prueba_regenerar_codigos_anula_los_anteriores(cliente):
    e = nueva_empresa(totp=False)
    ingresar(cliente, e["correo"])
    _, viejos = _activar_desde_la_pantalla(cliente)
    tok = leer_csrf(cliente, "/cuenta/2fa")
    r = cliente.post("/cuenta/2fa/codigos", data={"csrf": tok, "codigo": codigo_totp_actual(e["usuario_id"])})
    nuevos = re.findall(r"<li>([A-Z0-9]{5}-[A-Z0-9]{5})</li>", r.text)
    assert len(nuevos) == 10 and not set(nuevos) & set(viejos)
    filas = admin_sql("SELECT codigo_hash FROM codigo_recuperacion WHERE usuario_id = %s::uuid", (e["usuario_id"],))
    assert {f["codigo_hash"] for f in filas} == {totp.resumen_recuperacion(c) for c in nuevos}
