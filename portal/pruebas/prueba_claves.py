"""Pruebas de la política y el cifrado de contraseñas (sin base de datos)."""
from portal.acceso import claves, fichas


def prueba_cifrado_y_verificacion():
    guardada = claves.cifrar_clave("Prueba2026segura")
    assert guardada.startswith("$argon2id$") and "Prueba2026segura" not in guardada
    assert claves.verificar_clave("Prueba2026segura", guardada)
    assert not claves.verificar_clave("prueba2026segura", guardada)
    assert not claves.verificar_clave("x", "formato-invalido")


def prueba_scrypt_antiguo_se_acepta_y_pide_recifrar():
    import base64, hashlib, secrets
    sal = secrets.token_bytes(16)
    resumen = hashlib.scrypt(b"Antigua2026segura", salt=sal, n=2**14, r=8, p=1, dklen=32)
    antigua = f"scrypt${2**14}$8$1${base64.b64encode(sal).decode()}${base64.b64encode(resumen).decode()}"
    assert claves.verificar_clave("Antigua2026segura", antigua)
    assert not claves.verificar_clave("Otra2026segura", antigua)
    assert claves.necesita_recifrar(antigua)
    assert not claves.necesita_recifrar(claves.cifrar_clave("Antigua2026segura"))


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
