import tempfile

from app.servicios.firma import PSCSimulado

EMPRESA = {"id": "e1", "razon_social": "Prueba, C.A.", "rif": "J-12345678-9"}


def prueba_firma_y_verificacion():
    psc = PSCSimulado(tempfile.mkdtemp())
    doc = b"%PDF-1.4 recibo de prueba"
    f = psc.firmar(doc, EMPRESA, "Representante Legal")
    ok, mensaje = psc.verificar(doc, {"certificado_pem": f.certificado_pem, "firma_b64": f.firma_b64,
                                  "sello_tiempo": f.sello_tiempo})
    assert ok, mensaje


def prueba_documento_alterado_no_verifica():
    psc = PSCSimulado(tempfile.mkdtemp())
    f = psc.firmar(b"original", EMPRESA, "Representante Legal")
    ok, _ = psc.verificar(b"alterado", {"certificado_pem": f.certificado_pem, "firma_b64": f.firma_b64,
                                         "sello_tiempo": f.sello_tiempo})
    assert not ok


def prueba_certificado_de_otra_ac_no_verifica():
    a, b = PSCSimulado(tempfile.mkdtemp()), PSCSimulado(tempfile.mkdtemp())
    f = a.firmar(b"doc", EMPRESA, "Representante Legal")
    ok, mensaje = b.verificar(b"doc", {"certificado_pem": f.certificado_pem, "firma_b64": f.firma_b64,
                                   "sello_tiempo": f.sello_tiempo})
    assert not ok and "autoridad" in mensaje
