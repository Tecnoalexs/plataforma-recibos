"""Flujo completo: registro → trabajadores → nómina → generar → firmar → notificar →
trabajador confirma → verificación pública → anulación → reemplazo. Y aislamiento entre empresas."""
import re

from starlette.testclient import TestClient

from app import bd
from app.principal import aplicacion
from app.seguridad import verificar_cadena

from .conftest import leer_csrf, registrar_y_entrar, ultimo_codigo, crear_excel

TRABAJADORES = [
    ["cedula", "nombres", "cargo", "fecha_ingreso", "correo", "whatsapp"],
    ["V-20111222", "María José Pérez", "Cajera", "2023-03-01", "maria@prueba.ve", "04141112233"],
    ["V-20333444", "Carlos Gómez", "Almacenista", "01/06/2022", "carlos@prueba.ve", ""],
    ["V-bad", "Sin cédula", "", "", "x@prueba.ve", ""],
]
NOMINA = [
    ["cedula", "codigo_concepto", "descripcion", "tipo", "moneda", "monto"],
    ["V-20111222", "001", "Salario básico", "A", "VES", "1.300,00"],
    ["V-20111222", "010", "Bono de alimentación", "A", "USD", 40],
    ["V-20111222", "101", "S.S.O. 4%", "D", "VES", 52],
    ["V-20333444", "001", "Salario básico", "A", "VES", 900],
]


def _cargar_lote(c: TestClient, filas, desde="2026-11-16", hasta="2026-11-30") -> str:
    tok = leer_csrf(c, "/empresa/nomina/nueva")
    r = c.post("/empresa/nomina/nueva", data={"csrf": tok, "periodo_desde": desde, "periodo_hasta": hasta,
                                          "tipo": "quincenal", "tasa_bcv": "245,67"},
               files={"archivo": ("nomina.xlsx", crear_excel(filas))}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return r.headers["location"].rsplit("/", 1)[1]


def _generar_firmar_notificar(c: TestClient, lote: str, correo_firmante: str) -> None:
    tok = leer_csrf(c, f"/empresa/lotes/{lote}")
    assert c.post(f"/empresa/lotes/{lote}/generar", data={"csrf": tok}).status_code == 200
    c.post(f"/empresa/lotes/{lote}/solicitar-firma", data={"csrf": tok})
    r = c.post(f"/empresa/lotes/{lote}/firmar", data={"csrf": tok, "codigo": ultimo_codigo(correo_firmante)})
    assert "Lote firmado" in r.text
    r = c.post(f"/empresa/lotes/{lote}/notificar", data={"csrf": tok})
    assert "Se notificó a" in r.text


def prueba_flujo_completo_y_aislamiento():
    with TestClient(aplicacion) as c:
        registrar_y_entrar(c, "J-11111111-1", "rrhh@empresa-a.ve", "Empresa A, C.A.")

        # Trabajadores por Excel: 2 válidos, 1 con error
        tok = leer_csrf(c, "/empresa/trabajadores")
        r = c.post("/empresa/trabajadores/importar", data={"csrf": tok}, files={"archivo": ("t.xlsx", crear_excel(TRABAJADORES))})
        assert "2 nuevos" in r.text and "cédula inválida" in r.text

        # Archivo con errores no genera nada
        lote_malo = _cargar_lote(c, NOMINA + [["V-99999999", "001", "X", "A", "VES", 10]])
        r = c.get(f"/empresa/lotes/{lote_malo}")
        assert "no está registrada" in r.text and "/generar" not in r.text

        lote = _cargar_lote(c, NOMINA)
        _generar_firmar_notificar(c, lote, "rrhh@empresa-a.ve")
        recibos = bd.filas("SELECT * FROM recibo WHERE lote_id = ?", (lote,))
        assert len(recibos) == 2 and all(r["estado"] == "notificado" and r["hash_sha256"] for r in recibos)
        recibo = next(r for r in recibos if r["total_asig_usd"] == "40.00")

        # Facturación: 2 trabajadores procesados → cuota mínima Inicio
        r = c.get("/empresa/facturacion?mes=" + recibo["firmado_en"][:7])
        assert "S/ 60.00" in r.text

        # Otra empresa no ve nada de la primera
        with TestClient(aplicacion) as otra:
            registrar_y_entrar(otra, "J-22222222-2", "rrhh@empresa-b.ve", "Empresa B, C.A.")
            for url in (f"/empresa/recibos/{recibo['id']}", f"/empresa/lotes/{lote}", f"/empresa/recibos/{recibo['id']}/pdf",
                        f"/empresa/trabajadores/{recibo['trabajador_id']}"):
                assert otra.get(url).status_code == 404, url
            assert "María José" not in otra.get("/empresa/trabajadores").text

    # Portal del trabajador: acceso con cédula + OTP por WhatsApp
    with TestClient(aplicacion) as t:
        t.get(f"/t/acceso?c={recibo['codigo_verif']}")
        tok = leer_csrf(t, "/t/acceso")
        r = t.post("/t/acceso", data={"csrf": tok, "cedula": "20111222"}, follow_redirects=False)
        assert r.headers["location"] == "/t/codigo"
        r = t.post("/t/codigo", data={"csrf": tok, "codigo": ultimo_codigo("+584141112233")}, follow_redirects=False)
        assert r.headers["location"] == f"/t/recibos/{recibo['id']}"
        r = t.get(r.headers["location"])
        assert "Bs 1.248,00" in r.text and "US$ 40,00" in r.text
        assert bd.fila("SELECT estado FROM recibo WHERE id = ?", (recibo["id"],))["estado"] == "entregado"
        # No puede ver recibos de otro trabajador
        otro = bd.fila("SELECT id FROM recibo WHERE lote_id = ? AND id != ?", (lote, recibo["id"]))
        assert t.get(f"/t/recibos/{otro['id']}").status_code == 404
        # Confirma con observación
        t.post(f"/t/recibos/{recibo['id']}/solicitar-confirmacion", data={"csrf": tok, "observacion": "Falta el bono de transporte"})
        r = t.post(f"/t/recibos/{recibo['id']}/confirmar", data={"csrf": tok, "codigo": ultimo_codigo("+584141112233")})
        assert "Confirmaste la recepción" in r.text
        pdf = t.get(f"/t/recibos/{recibo['id']}/pdf")
        assert pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF")

    fila = bd.fila("SELECT * FROM recibo WHERE id = ?", (recibo["id"],))
    assert fila["estado"] == "confirmado" and fila["observacion"] == "Falta el bono de transporte"
    evidencias = bd.filas("SELECT * FROM evidencia WHERE recibo_id = ? ORDER BY rowid", (recibo["id"],))
    assert [e["evento"] for e in evidencias][:3] == ["generado", "firmado", "notificado"]
    assert "confirmado" in [e["evento"] for e in evidencias]
    assert verificar_cadena(evidencias)
    # Alterar un evento rompe la cadena
    evidencias[1]["detalle"] = '{"firmante": "otra persona"}'
    assert not verificar_cadena(evidencias)

    # Verificación pública: auténtico y sin montos
    with TestClient(aplicacion) as p:
        r = p.get(f"/verificar/{recibo['codigo_verif']}")
        assert "Recibo auténtico" in r.text and "1.248" not in r.text and "V-*****222" in r.text
        assert p.get("/verificar/RP-0000-0000").status_code == 404

    # Anular y reemplazar
    with TestClient(aplicacion) as c:
        tok = leer_csrf(c, "/ingresar")
        c.post("/ingresar", data={"csrf": tok, "correo": "rrhh@empresa-a.ve", "clave": "ClaveSegura2026"})
        tok = leer_csrf(c, "/ingresar/codigo")
        c.post("/ingresar/codigo", data={"csrf": tok, "codigo": ultimo_codigo("rrhh@empresa-a.ve")})
        tok = leer_csrf(c, f"/empresa/recibos/{recibo['id']}")
        r = c.post(f"/empresa/recibos/{recibo['id']}/anular", data={"csrf": tok, "motivo": "corto"})
        assert "al menos 10 caracteres" in r.text
        r = c.post(f"/empresa/recibos/{recibo['id']}/anular", data={"csrf": tok, "motivo": "Bono de alimentación mal calculado"})
        assert "Recibo anulado" in r.text
        corregida = [NOMINA[0], NOMINA[1], ["V-20111222", "010", "Bono de alimentación", "A", "USD", 45], NOMINA[3]]
        lote2 = _cargar_lote(c, corregida)
        _generar_firmar_notificar(c, lote2, "rrhh@empresa-a.ve")
        nuevo = bd.fila("SELECT * FROM recibo WHERE reemplaza_a = ?", (recibo["id"],))
        assert nuevo and nuevo["lote_id"] == lote2
        r = c.get(f"/verificar/{recibo['codigo_verif']}")
        assert "ANULADO" in r.text and nuevo["codigo_verif"] in r.text


def prueba_csrf_y_acceso_sin_sesion():
    with TestClient(aplicacion) as c:
        assert c.get("/empresa", follow_redirects=False).headers["location"].startswith("/ingresar")
        assert c.post("/ingresar", data={"correo": "a@b.c", "clave": "x"}).status_code == 403
        assert c.get("/t/recibos", follow_redirects=False).headers["location"] == "/t/acceso"


def prueba_otp_limita_intentos():
    with TestClient(aplicacion) as c:
        registrar_y_entrar(c, "J-33333333-3", "rrhh@empresa-c.ve")
        c.get("/salir")
        tok = leer_csrf(c, "/ingresar")
        c.post("/ingresar", data={"csrf": tok, "correo": "rrhh@empresa-c.ve", "clave": "ClaveSegura2026"})
        tok = leer_csrf(c, "/ingresar/codigo")
        for _ in range(3):
            c.post("/ingresar/codigo", data={"csrf": tok, "codigo": "000000"})
        r = c.post("/ingresar/codigo", data={"csrf": tok, "codigo": ultimo_codigo("rrhh@empresa-c.ve")})
        assert "Superaste los intentos" in r.text or "Solicita uno nuevo" in r.text


def prueba_roles_analista_no_firma():
    with TestClient(aplicacion) as c:
        registrar_y_entrar(c, "J-44444444-4", "admin@empresa-d.ve")
        tok = leer_csrf(c, "/empresa/usuarios")
        r = c.post("/empresa/usuarios", data={"csrf": tok, "nombre": "Analista", "correo": "analista@empresa-d.ve",
                                          "roles": "analista"})
        temporal = re.search(r"contraseña temporal (\S+)\)", r.text).group(1)
    with TestClient(aplicacion) as a:
        tok = leer_csrf(a, "/ingresar")
        a.post("/ingresar", data={"csrf": tok, "correo": "analista@empresa-d.ve", "clave": temporal})
        tok = leer_csrf(a, "/ingresar/codigo")
        a.post("/ingresar/codigo", data={"csrf": tok, "codigo": ultimo_codigo("analista@empresa-d.ve")})
        assert a.get("/empresa/firma").status_code == 403
        assert a.get("/empresa/facturacion").status_code == 403
        assert a.get("/empresa/trabajadores").status_code == 200
