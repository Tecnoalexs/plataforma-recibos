"""«Olvidé mi contraseña»: enlace de un solo uso, vencimiento y respuesta que no revela cuentas."""
import re

from starlette.testclient import TestClient

from .conftest import admin_sql, ingresar, leer_csrf, nueva_empresa, ultimo_correo

NUEVA = "Recuperada#2027"


def _pedir(cliente, correo):
    tok = leer_csrf(cliente, "/clave/olvide")
    return cliente.post("/clave/olvide", data={"csrf": tok, "correo": correo})


def _enlace(correo):
    return re.search(r"http://testserver(/clave/restablecer\?t=\S+)", ultimo_correo(correo)).group(1)


def prueba_misma_respuesta_exista_o_no(cliente):
    e = nueva_empresa()
    assert _pedir(cliente, "nadie@noexiste.ve").text.count("Revisa tu correo") == _pedir(cliente, e["correo"]).text.count("Revisa tu correo") >= 1
    assert ultimo_correo("nadie@noexiste.ve") == ""


def prueba_restablecer_desbloquea_y_cierra_sesiones(cliente):
    e = nueva_empresa()
    with TestClient(cliente.app) as sesion_vieja:
        ingresar(sesion_vieja, e["correo"])
        admin_sql("UPDATE usuario SET intentos_fallidos = 5, bloqueado_hasta = now() + interval '10 minutes' WHERE correo = %s",
                  (e["correo"],))
        _pedir(cliente, e["correo"])
        enlace = _enlace(e["correo"])
        token = enlace.split("t=")[1]
        assert not admin_sql("SELECT 1 FROM restablecimiento_clave WHERE token_hash = %s", (token,))
        tok = leer_csrf(cliente, enlace)
        r = cliente.post("/clave/restablecer", data={"csrf": tok, "token": token, "nueva": "corta", "confirmacion": "corta"})
        assert r.status_code == 400
        r = cliente.post("/clave/restablecer", data={"csrf": tok, "token": token, "nueva": NUEVA, "confirmacion": NUEVA})
        assert "Ya puedes ingresar" in r.text
        assert sesion_vieja.get("/inicio", follow_redirects=False).headers["location"] == "/ingresar"
    with TestClient(cliente.app) as c:
        assert ingresar(c, e["correo"], NUEVA).headers["location"] == "/inicio"
    # El enlace no sirve dos veces
    assert cliente.get(enlace).status_code == 400


def prueba_enlace_vencido(cliente):
    e = nueva_empresa()
    _pedir(cliente, e["correo"])
    enlace = _enlace(e["correo"])
    admin_sql("UPDATE restablecimiento_clave SET expira_en = now() - interval '1 second' WHERE usuario_id = %s::uuid",
              (e["usuario_id"],))
    assert cliente.get(enlace).status_code == 400


def prueba_un_enlace_nuevo_anula_el_anterior(cliente):
    e = nueva_empresa()
    _pedir(cliente, e["correo"])
    primero = _enlace(e["correo"])
    _pedir(cliente, e["correo"])
    assert cliente.get(primero).status_code == 400
    assert cliente.get(_enlace(e["correo"])).status_code == 200


def prueba_maximo_tres_enlaces_por_hora(cliente):
    e = nueva_empresa()
    for _ in range(4):
        _pedir(cliente, e["correo"])
    n = admin_sql("SELECT count(*) AS n FROM restablecimiento_clave WHERE usuario_id = %s::uuid", (e["usuario_id"],))[0]["n"]
    assert n == 3
