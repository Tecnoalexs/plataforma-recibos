"""Prepara datos de demostración del módulo de acceso.

    python -m portal.herramientas.demo

Crea dos empresas ficticias con usuarios de prueba, todos con la contraseña Demo2026segura,
un trabajador que ingresa con su cédula y un operador de la plataforma.
Los administradores y el operador deberán activar su autenticador en el primer ingreso.
"""
from __future__ import annotations

import psycopg
from psycopg.rows import dict_row

from ..acceso import claves
from ..nucleo import configuracion
from .crear_empresa import crear_empresa
from .crear_operador import crear_operador
from .migrar import migrar

CLAVE_DEMO = "Demo2026segura"


def preparar_demo(url_admin: str | None = None) -> None:
    url_admin = url_admin or configuracion.BD_URL_ADMIN
    migrar(url_admin, mostrar=False)
    with psycopg.connect(url_admin, row_factory=dict_row) as con:
        if con.execute("SELECT 1 FROM empresa WHERE rif = 'J-40123456-7'").fetchone():
            print("Los datos de demostración ya existen.")
            return
    a = crear_empresa("J-40123456-7", "Comercial Los Andes, C.A.", "Carmen Díaz", "admin@losandes.demo",
                      CLAVE_DEMO, ("admin", "firmante"), url_admin)
    with psycopg.connect(url_admin, row_factory=dict_row) as con:
        for nombre, correo, roles in (("Luis Pérez", "nomina@losandes.demo", ("analista",)),
                                      ("Yelitza Contreras", "rrhh@losandes.demo", ("analista", "firmante"))):
            u = con.execute("""INSERT INTO usuario (empresa_id, nombre, correo, clave_cifrada, correo_verificado_en)
                               VALUES (%s::uuid, %s, %s, %s, now()) RETURNING id""",
                            (a["empresa_id"], nombre, correo, claves.cifrar_clave(CLAVE_DEMO))).fetchone()["id"]
            for rol in roles:
                con.execute("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, %s, %s::uuid)",
                            (str(u), rol, a["empresa_id"]))
        # Trabajador sin correo: ingresa con su cédula y la contraseña, sin segundo paso
        u = con.execute("""INSERT INTO usuario (empresa_id, nombre, tipo_documento, documento, clave_cifrada)
                           VALUES (%s::uuid, 'José Ramírez', 'cedula', 'V12345678', %s) RETURNING id""",
                        (a["empresa_id"], claves.cifrar_clave(CLAVE_DEMO))).fetchone()["id"]
        con.execute("INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (%s::uuid, 'trabajador', %s::uuid)",
                    (str(u), a["empresa_id"]))
        con.execute("UPDATE usuario SET correo_verificado_en = now() WHERE correo LIKE '%%.demo'")
    crear_empresa("J-50987654-3", "Distribuidora El Ávila, C.A.", "Rafael Briceño", "admin@elavila.demo",
                  CLAVE_DEMO, ("admin",), url_admin)
    crear_operador("Operador ReciboVE", "operador@recibove.demo", CLAVE_DEMO, url_admin)
    with psycopg.connect(url_admin) as con:
        con.execute("UPDATE usuario SET correo_verificado_en = now() WHERE correo LIKE '%%.demo'")
    print("Datos de demostración listos. Contraseña de todos los usuarios:", CLAVE_DEMO)
    print("  admin@losandes.demo   (Superadministrador, administrador y firmante: activará su autenticador)")
    print("  nomina@losandes.demo  (analista)")
    print("  rrhh@losandes.demo    (analista y firmante)")
    print("  admin@elavila.demo    (administrador de otra empresa)")
    print("  V12345678             (trabajador sin correo: ingresa con su cédula)")
    print("  operador@recibove.demo (operador de la plataforma: crea y suspende empresas)")


if __name__ == "__main__":
    preparar_demo()
