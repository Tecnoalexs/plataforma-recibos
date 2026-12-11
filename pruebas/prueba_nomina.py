from decimal import Decimal

from app.servicios import nomina


def prueba_normalizar_cedula():
    assert nomina.normalizar_cedula("v12.345.678") == "V-12345678"
    assert nomina.normalizar_cedula("12345678") == "V-12345678"
    assert nomina.normalizar_cedula("E-81234567") == "E-81234567"
    assert nomina.normalizar_cedula("X-1") is None


def prueba_normalizar_rif_y_whatsapp():
    assert nomina.normalizar_rif("j123456789") == "J-12345678-9"
    assert nomina.normalizar_whatsapp("0414-123.45.67") == "+584141234567"


def prueba_montos_en_formato_venezolano():
    assert nomina.convertir_monto("1.234,56") == Decimal("1234.56")
    assert nomina.convertir_monto("1234,5") == Decimal("1234.50")
    assert nomina.convertir_monto(1300) == Decimal("1300.00")
    assert nomina.convertir_monto("abc") is None


def _validar(filas, tasa=Decimal("245.67")):
    return nomina.validar_nomina(nomina.COLUMNAS_NOMINA, filas, {"V-12345678"}, tasa)


def prueba_archivo_valido():
    r = _validar([["V-12345678", "001", "Salario", "A", "VES", "1300"],
                  ["V-12345678", "010", "Bono", "A", "USD", 40]])
    assert r.ok and len(r.filas_validas) == 2


def prueba_errores_por_fila():
    r = _validar([["V-99999999", "001", "Salario", "A", "VES", 100],
                  ["V-12345678", "002", "Algo", "X", "EUR", -5]])
    assert not r.ok
    assert "no está registrada" in r.errores[0]["error"]
    assert "tipo" in r.errores[1]["error"] and "moneda" in r.errores[1]["error"] and "mayor que cero" in r.errores[1]["error"]


def prueba_usd_exige_tasa_bcv():
    r = _validar([["V-12345678", "010", "Bono", "A", "USD", 40]], tasa=None)
    assert any("tasa BCV" in e["error"] for e in r.errores)


def prueba_neto_negativo_es_error():
    r = _validar([["V-12345678", "001", "Salario", "A", "VES", 100], ["V-12345678", "101", "Préstamo", "D", "VES", 150]])
    assert any("negativo" in e["error"] for e in r.errores)


def prueba_faltan_columnas():
    r = nomina.validar_nomina(["cedula", "monto"], [], set(), None)
    assert "Faltan columnas" in r.errores[0]["error"]
