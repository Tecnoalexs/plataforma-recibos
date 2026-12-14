"""Sesiones en el servidor: salir, inactividad, cambio de clave, clave temporal y otras sesiones."""
from starlette.testclient import TestClient

from .conftest import CLAVE, admin_sql, agregar_usuario, ingresar, leer_csrf, nueva_empresa


def prueba_salir_invalida_el_token(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    token = cliente.cookies.get("sesion")
    tok = leer_csrf(cliente, "/inicio")
    r = cliente.post("/salir", data={"csrf": tok}, follow_redirects=False)
    assert r.headers["location"] == "/ingresar"
    # Aunque alguien hubiera copiado la cookie, ya no sirve
    with TestClient(cliente.app, cookies={"sesion": token}) as ladron:
        assert ladron.get("/inicio", follow_redirects=False).headers["location"] == "/ingresar"


def prueba_salir_solo_por_post(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    assert cliente.get("/salir").status_code == 405


def prueba_inactividad_cierra_la_sesion(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    admin_sql("""UPDATE sesion SET ultima_actividad = now() - interval '61 minutes'
                 WHERE usuario_id = %s::uuid""", (e["usuario_id"],))
    r = cliente.get("/inicio", follow_redirects=False)
    assert r.headers["location"] == "/ingresar"


def prueba_limite_absoluto_de_sesion(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    admin_sql("UPDATE sesion SET expira_en = now() - interval '1 second' WHERE usuario_id = %s::uuid", (e["usuario_id"],))
    assert cliente.get("/inicio", follow_redirects=False).headers["location"] == "/ingresar"


def prueba_cambiar_clave_cierra_las_otras_sesiones(cliente):
    e = nueva_empresa()
    with TestClient(cliente.app) as otra_compu:
        ingresar(otra_compu, e["correo"])
        ingresar(cliente, e["correo"])
        assert "Cerrar las demás" in cliente.get("/cuenta").text
        tok = leer_csrf(cliente, "/cuenta/clave")
        r = cliente.post("/cuenta/clave", data={"csrf": tok, "actual": "Mala2026clave", "nueva": "Nueva#Clave2027",
                                                "confirmacion": "Nueva#Clave2027"})
        assert r.status_code == 400 and "La contraseña actual no es correcta" in r.text
        r = cliente.post("/cuenta/clave", data={"csrf": tok, "actual": CLAVE, "nueva": "Nueva#Clave2027",
                                                "confirmacion": "Nueva#Clave2027"})
        assert "Tu contraseña cambió" in r.text
        assert cliente.get("/inicio").status_code == 200
        assert otra_compu.get("/inicio", follow_redirects=False).headers["location"] == "/ingresar"
    with TestClient(cliente.app) as nueva:
        assert ingresar(nueva, e["correo"], "Nueva#Clave2027").headers["location"] == "/inicio"


def prueba_clave_nueva_debe_cumplir_reglas(cliente):
    e = nueva_empresa()
    ingresar(cliente, e["correo"])
    tok = leer_csrf(cliente, "/cuenta/clave")
    r = cliente.post("/cuenta/clave", data={"csrf": tok, "actual": CLAVE, "nueva": "corta1", "confirmacion": "otra"})
    assert r.status_code == 400 and "no coinciden" in r.text and "al menos 10" in r.text
    r = cliente.post("/cuenta/clave", data={"csrf": tok, "actual": CLAVE, "nueva": CLAVE, "confirmacion": CLAVE})
    assert "distinta de la actual" in r.text


def prueba_clave_temporal_obliga_a_cambiarla(cliente):
    e = nueva_empresa()
    nuevo = agregar_usuario(e["empresa_id"], debe_cambiar=True)
    r = ingresar(cliente, nuevo)
    assert r.headers["location"] == "/cuenta/clave"
    assert cliente.get("/inicio", follow_redirects=False).headers["location"] == "/cuenta/clave"
    tok = leer_csrf(cliente, "/cuenta/clave")
    cliente.post("/cuenta/clave", data={"csrf": tok, "actual": CLAVE, "nueva": "MiPropia#2027x", "confirmacion": "MiPropia#2027x"})
    assert cliente.get("/inicio").status_code == 200


def prueba_cerrar_otras_sesiones(cliente):
    e = nueva_empresa()
    with TestClient(cliente.app) as otra:
        ingresar(otra, e["correo"])
        ingresar(cliente, e["correo"])
        tok = leer_csrf(cliente, "/cuenta")
        r = cliente.post("/cuenta/sesiones/cerrar-otras", data={"csrf": tok})
        assert "Cerramos 1 sesión" in r.text
        assert otra.get("/inicio", follow_redirects=False).headers["location"] == "/ingresar"
