"""Pruebas de la política y el cifrado de contraseñas (sin base de datos)."""
from portal.acceso import claves, fichas


def prueba_cifrado_y_verificacion():
    guardada = claves.cifrar_clave("Prueba2026segura")
    assert guardada.startswith("scrypt$") and "Prueba2026segura" not in guardada
    assert claves.verificar_clave("Prueba2026segura", guardada)
    assert not claves.verificar_clave("prueba2026segura", guardada)
    assert not claves.verificar_clave("x", "formato-invalido")


def prueba_misma_clave_da_resumen_distinto():
    assert claves.cifrar_clave("Prueba2026segura") != claves.cifrar_clave("Prueba2026segura")


def prueba_politica():
    assert claves.errores_de_politica("Caracas#Andes77", "ana@x.ve", "Ana Pérez") == []
    assert "Debe tener al menos 10 caracteres." in claves.errores_de_politica("abc123")
    assert "Debe combinar letras y números." in claves.errores_de_politica("soloLetrasLargas")
    assert "Es demasiado común o fácil de adivinar." in claves.errores_de_politica("venezuela123")
    assert "No debe contener tu correo." in claves.errores_de_politica("mariaperez2026", "mariaperez@x.ve")
    assert "No debe contener tu nombre." in claves.errores_de_politica("Gonzalez2026x", "a@x.ve", "Luis González")


def prueba_clave_temporal_cumple_la_politica():
    for _ in range(50):
        assert claves.errores_de_politica(claves.clave_temporal()) == []


def prueba_codigos_y_tokens():
    codigo = fichas.nuevo_codigo()
    assert len(codigo) == 6 and codigo.isdigit()
    assert fichas.codigo_correcto(codigo, fichas.resumen_codigo(codigo))
    token, resumen = fichas.nuevo_token()
    assert len(token) >= 40 and resumen == fichas.resumen(token) and token not in resumen
    assert fichas.ocultar_correo("maria.perez@empresa.com") == "m***z@empresa.com"
