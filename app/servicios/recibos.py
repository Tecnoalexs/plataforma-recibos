"""Ciclo de vida de lotes y recibos.

Estados del recibo: borrador → firmado → notificado → entregado → confirmado; y anulado.
Un recibo firmado nunca se edita: se anula y el siguiente lote del mismo período lo reemplaza.

En producción cada operación de lote corre como tarea en una cola (SQS); aquí se
ejecuta en el mismo proceso porque los lotes de prueba son pequeños.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from decimal import Decimal
from pathlib import Path

from .. import bd, configuracion
from ..seguridad import registrar_evidencia
from . import firma as firma_srv
from . import notificaciones, pdf

TRANSICIONES = {
    "borrador": {"firmado", "anulado"},
    "firmado": {"notificado", "anulado"},
    "notificado": {"entregado", "confirmado", "anulado"},
    "entregado": {"confirmado", "anulado"},
    "confirmado": {"anulado"},
    "anulado": set(),
}

ETIQUETAS = {
    "borrador": "Borrador", "firmado": "Firmado", "notificado": "Notificado", "entregado": "Entregado",
    "confirmado": "Confirmado", "anulado": "Anulado",
    "con_errores": "Con errores", "validado": "Validado", "generado": "Generado",
}

_ALFABETO = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"


class ErrorTransicion(Exception):
    pass


def nuevo_codigo() -> str:
    c = "".join(secrets.choice(_ALFABETO) for _ in range(8))
    return f"RP-{c[:4]}-{c[4:]}"


def _carpeta_pdf(empresa_id: str) -> Path:
    d = configuracion.CARPETA_DATOS / "pdf" / empresa_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def ruta_pdf(recibo: dict) -> Path | None:
    return Path(recibo["archivo_pdf"]) if recibo.get("archivo_pdf") else None


def _cambiar_estado(con, recibo: dict, nuevo: str, extra: dict | None = None) -> None:
    if nuevo not in TRANSICIONES[recibo["estado"]]:
        raise ErrorTransicion(f"No se puede pasar de {recibo['estado']} a {nuevo}")
    campos = {"estado": nuevo, **(extra or {})}
    sets = ", ".join(f"{k} = :{k}" for k in campos)
    con.execute(f"UPDATE recibo SET {sets} WHERE id = :id AND empresa_id = :empresa_id",
                {**campos, "id": recibo["id"], "empresa_id": recibo["empresa_id"]})
    recibo.update(campos)


# ------------------------------------------------------------------ lotes
def crear_lote(empresa_id: str, usuario_id: str, periodo_desde: str, periodo_hasta: str, tipo: str,
               tasa_bcv: Decimal | None, archivo_nombre: str, contenido: bytes, resultado) -> str:
    with bd.transaccion() as con:
        numero = con.execute("SELECT COALESCE(MAX(numero), 0) + 1 FROM lote_nomina WHERE empresa_id = ?",
                             (empresa_id,)).fetchone()[0]
        lote_id = bd.nuevo_id()
        bd.insertar(con, "lote_nomina", {
            "id": lote_id, "empresa_id": empresa_id, "numero": numero, "periodo_desde": periodo_desde,
            "periodo_hasta": periodo_hasta, "tipo": tipo, "tasa_bcv": str(tasa_bcv) if tasa_bcv else None,
            "estado": "validado" if resultado.ok else "con_errores", "archivo_nombre": archivo_nombre,
            "archivo_sha256": hashlib.sha256(contenido).hexdigest(),
            "total_filas": len(resultado.filas_validas) + len([e for e in resultado.errores if e.get("fila", 0) > 1]),
            "errores_json": json.dumps(resultado.errores + [dict(a, advertencia=True) for a in resultado.advertencias],
                                       ensure_ascii=False),
            "filas_json": json.dumps(resultado.filas_validas, ensure_ascii=False),
            "creado_por": usuario_id, "creado_en": bd.ahora(),
        })
    return lote_id


def _datos_recibo(con, recibo_id: str):
    r = dict(con.execute("SELECT * FROM recibo WHERE id = ?", (recibo_id,)).fetchone())
    t = dict(con.execute("SELECT * FROM trabajador WHERE id = ?", (r["trabajador_id"],)).fetchone())
    lote = dict(con.execute("SELECT * FROM lote_nomina WHERE id = ?", (r["lote_id"],)).fetchone())
    e = dict(con.execute("SELECT * FROM empresa WHERE id = ?", (r["empresa_id"],)).fetchone())
    lineas = [dict(x) for x in con.execute("SELECT * FROM recibo_linea WHERE recibo_id = ? ORDER BY orden", (recibo_id,))]
    reemplaza = None
    if r["reemplaza_a"]:
        reemplaza = con.execute("SELECT codigo_verif FROM recibo WHERE id = ?", (r["reemplaza_a"],)).fetchone()[0]
    return r, t, lote, e, lineas, reemplaza


def generar_recibos(empresa_id: str, lote_id: str, ip: str | None = None) -> int:
    """Crea un recibo borrador por trabajador a partir de las filas validadas del lote."""
    with bd.transaccion() as con:
        lote = con.execute("SELECT * FROM lote_nomina WHERE id = ? AND empresa_id = ?", (lote_id, empresa_id)).fetchone()
        if lote is None or lote["estado"] != "validado":
            raise ErrorTransicion("Solo se generan recibos de un lote validado y sin errores")
        filas = json.loads(lote["filas_json"])
        por_trab: dict[str, list[dict]] = {}
        for f in filas:
            por_trab.setdefault(f["cedula"], []).append(f)
        creados = []
        for cedula, items in por_trab.items():
            trab = con.execute("SELECT id FROM trabajador WHERE empresa_id = ? AND cedula = ?",
                               (empresa_id, cedula)).fetchone()
            totales = {"asignacion_VES": Decimal(0), "deduccion_VES": Decimal(0),
                   "asignacion_USD": Decimal(0), "deduccion_USD": Decimal(0)}
            for it in items:
                totales[f"{it['tipo']}_{it['moneda']}"] += Decimal(it["monto"])
            anterior = con.execute(
                """SELECT r.id FROM recibo r JOIN lote_nomina l ON l.id = r.lote_id
                   WHERE r.empresa_id = ? AND r.trabajador_id = ? AND r.estado = 'anulado'
                     AND l.periodo_desde = ? AND l.periodo_hasta = ? AND l.tipo = ?
                     AND NOT EXISTS (SELECT 1 FROM recibo x WHERE x.reemplaza_a = r.id)
                   ORDER BY r.anulado_en DESC LIMIT 1""",
                (empresa_id, trab["id"], lote["periodo_desde"], lote["periodo_hasta"], lote["tipo"])).fetchone()
            rid = bd.nuevo_id()
            bd.insertar(con, "recibo", {
                "id": rid, "empresa_id": empresa_id, "lote_id": lote_id, "trabajador_id": trab["id"],
                "estado": "borrador", "total_asig_ves": str(totales["asignacion_VES"]),
                "total_deduc_ves": str(totales["deduccion_VES"]), "total_asig_usd": str(totales["asignacion_USD"]),
                "total_deduc_usd": str(totales["deduccion_USD"]), "codigo_verif": nuevo_codigo(),
                "reemplaza_a": anterior["id"] if anterior else None, "creado_en": bd.ahora(),
            })
            for orden, it in enumerate(items, start=1):
                bd.insertar(con, "recibo_linea", {
                    "id": bd.nuevo_id(), "empresa_id": empresa_id, "recibo_id": rid, "orden": orden,
                    "codigo": it["codigo"], "descripcion": it["descripcion"], "tipo": it["tipo"],
                    "moneda": it["moneda"], "monto": it["monto"],
                })
            creados.append(rid)
        for rid in creados:
            r, t, l, e, lineas, reemplaza = _datos_recibo(con, rid)
            contenido = pdf.generar_pdf(e, t, l, r, lineas, firma=None, reemplaza_codigo=reemplaza)
            ruta = _carpeta_pdf(empresa_id) / f"{rid}-borrador.pdf"
            ruta.write_bytes(contenido)
            con.execute("UPDATE recibo SET archivo_pdf = ? WHERE id = ?", (str(ruta), rid))
            registrar_evidencia(con, empresa_id, rid, "generado", {"lote": l["numero"], "lineas": len(lineas)}, ip)
        con.execute("UPDATE lote_nomina SET estado = 'generado' WHERE id = ?", (lote_id,))
    return len(creados)


def firmar_lote(empresa_id: str, lote_id: str, usuario: dict, ip: str | None = None) -> int:
    proveedor = firma_srv.proveedor()
    with bd.transaccion() as con:
        lote = con.execute("SELECT * FROM lote_nomina WHERE id = ? AND empresa_id = ?", (lote_id, empresa_id)).fetchone()
        if lote is None or lote["estado"] != "generado":
            raise ErrorTransicion("Solo se firma un lote con recibos generados y aún sin firmar")
        ids = [x[0] for x in con.execute(
            "SELECT id FROM recibo WHERE lote_id = ? AND estado = 'borrador' ORDER BY creado_en", (lote_id,))]
        fecha = bd.ahora()
        for rid in ids:
            r, t, l, e, lineas, reemplaza = _datos_recibo(con, rid)
            info_firma = {"firmante": usuario["nombre"], "fecha": fecha, "proveedor": proveedor.nombre}
            contenido = pdf.generar_pdf(e, t, l, r, lineas, firma=info_firma, reemplaza_codigo=reemplaza)
            resultado = proveedor.firmar(contenido, e, usuario["nombre"])
            ruta = _carpeta_pdf(empresa_id) / f"{rid}.pdf"
            ruta.write_bytes(contenido)
            os.chmod(ruta, 0o444)   # inmutable en disco; en producción, S3 Object Lock
            borrador = _carpeta_pdf(empresa_id) / f"{rid}-borrador.pdf"
            if borrador.exists():
                borrador.unlink()
            bd.insertar(con, "firma", {
                "id": bd.nuevo_id(), "empresa_id": empresa_id, "recibo_id": rid,
                "proveedor": resultado.proveedor, "algoritmo": resultado.algoritmo, "firma_b64": resultado.firma_b64,
                "certificado_pem": resultado.certificado_pem, "firmante_nombre": resultado.firmante_nombre,
                "sello_tiempo": json.dumps(resultado.sello_tiempo), "creado_en": fecha,
            })
            _cambiar_estado(con, r, "firmado", {
                "hash_sha256": hashlib.sha256(contenido).hexdigest(), "archivo_pdf": str(ruta), "firmado_en": fecha,
            })
            registrar_evidencia(con, empresa_id, rid, "firmado", {
                "firmante": usuario["nombre"], "hash": r["hash_sha256"], "proveedor": resultado.proveedor,
                "sello_tiempo": resultado.sello_tiempo["fecha"],
            }, ip)
        con.execute("UPDATE lote_nomina SET estado = 'firmado', firmado_por = ?, firmado_en = ? WHERE id = ?",
                    (usuario["id"], fecha, lote_id))
    return len(ids)


def notificar_lote(empresa_id: str, lote_id: str, ip: str | None = None) -> dict:
    enviados, sin_contacto = 0, 0
    with bd.transaccion() as con:
        lote = con.execute("SELECT * FROM lote_nomina WHERE id = ? AND empresa_id = ?", (lote_id, empresa_id)).fetchone()
        if lote is None or lote["estado"] not in ("firmado", "notificado"):
            raise ErrorTransicion("Primero hay que firmar el lote")
        empresa = con.execute("SELECT * FROM empresa WHERE id = ?", (empresa_id,)).fetchone()
        recs = [dict(x) for x in con.execute(
            """SELECT r.*, t.nombres, t.correo, t.whatsapp FROM recibo r JOIN trabajador t ON t.id = r.trabajador_id
               WHERE r.lote_id = ? AND r.estado = 'firmado'""", (lote_id,))]
        for r in recs:
            enlace = f"{configuracion.URL_BASE}/t/acceso?c={r['codigo_verif']}"
            cuerpo = (f"Hola {r['nombres'].split()[0]}, {empresa['razon_social']} emitió tu recibo de pago del "
                      f"{pdf.formato_fecha(lote['periodo_desde'])} al {pdf.formato_fecha(lote['periodo_hasta'])}. "
                      f"Revísalo y confirma que lo recibiste aquí: {enlace}")
            trab = {"empresa_id": empresa_id, "correo": r["correo"], "whatsapp": r["whatsapp"]}
            canales = notificaciones.enviar_a_trabajador(trab, "Tu recibo de pago está disponible", cuerpo, con)
            if not canales:
                sin_contacto += 1
                continue
            _cambiar_estado(con, r, "notificado", {"notificado_en": bd.ahora()})
            destinos = [notificaciones.ocultar(d) for d in (r["whatsapp"], r["correo"]) if d]
            registrar_evidencia(con, empresa_id, r["id"], "notificado", {"canales": canales, "destinos": destinos}, ip)
            enviados += 1
        con.execute("UPDATE lote_nomina SET estado = 'notificado' WHERE id = ?", (lote_id,))
    return {"enviados": enviados, "sin_contacto": sin_contacto}


# ------------------------------------------------------------------ recibo individual
def marcar_abierto(recibo_id: str, ip: str | None, ua: str | None) -> None:
    with bd.transaccion() as con:
        r = dict(con.execute("SELECT * FROM recibo WHERE id = ?", (recibo_id,)).fetchone())
        if r["estado"] == "notificado":
            _cambiar_estado(con, r, "entregado", {"entregado_en": bd.ahora()})
        if r["estado"] != "anulado":
            registrar_evidencia(con, r["empresa_id"], recibo_id, "abierto", {}, ip, ua)


def confirmar(recibo_id: str, observacion: str | None, ip: str | None, ua: str | None) -> None:
    with bd.transaccion() as con:
        r = dict(con.execute("SELECT * FROM recibo WHERE id = ?", (recibo_id,)).fetchone())
        obs = (observacion or "").strip()[:500] or None
        _cambiar_estado(con, r, "confirmado", {"confirmado_en": bd.ahora(), "observacion": obs})
        registrar_evidencia(con, r["empresa_id"], recibo_id, "confirmado",
                            {"metodo": "OTP", "observacion": obs, "hash_documento": r["hash_sha256"]}, ip, ua)


def anular(empresa_id: str, recibo_id: str, motivo: str, usuario: dict, ip: str | None) -> None:
    motivo = (motivo or "").strip()
    if len(motivo) < 10:
        raise ErrorTransicion("Escribe el motivo de la anulación (al menos 10 caracteres)")
    with bd.transaccion() as con:
        r = con.execute("SELECT * FROM recibo WHERE id = ? AND empresa_id = ?", (recibo_id, empresa_id)).fetchone()
        if r is None:
            raise ErrorTransicion("Recibo no encontrado")
        r = dict(r)
        _cambiar_estado(con, r, "anulado", {"anulado_en": bd.ahora(), "anulado_motivo": motivo})
        registrar_evidencia(con, empresa_id, recibo_id, "anulado", {"motivo": motivo, "por": usuario["nombre"]}, ip)


def verificar(codigo: str) -> dict | None:
    """Datos públicos de verificación: nunca montos."""
    r = bd.fila(
        """SELECT r.*, e.razon_social, e.rif, l.periodo_desde, l.periodo_hasta, l.tipo, t.nombres, t.cedula
           FROM recibo r JOIN empresa e ON e.id = r.empresa_id JOIN lote_nomina l ON l.id = r.lote_id
           JOIN trabajador t ON t.id = r.trabajador_id WHERE r.codigo_verif = ?""", (codigo.strip().upper(),))
    if r is None:
        return None
    resultado = {"recibo": r, "firma_ok": False, "mensaje": "El recibo aún no está firmado", "firma": None,
           "reemplazo": None, "reemplaza": None}
    f = bd.fila("SELECT * FROM firma WHERE recibo_id = ? ORDER BY creado_en DESC LIMIT 1", (r["id"],))
    ruta = ruta_pdf(r)
    if f and ruta and ruta.exists():
        contenido = ruta.read_bytes()
        if hashlib.sha256(contenido).hexdigest() != r["hash_sha256"]:
            resultado["mensaje"] = "El archivo guardado no coincide con el hash registrado"
        else:
            resultado["firma_ok"], resultado["mensaje"] = firma_srv.proveedor().verificar(contenido, f)
        resultado["firma"] = {**f, "sello": json.loads(f["sello_tiempo"])}
    resultado["reemplazo"] = bd.fila("SELECT codigo_verif FROM recibo WHERE reemplaza_a = ?", (r["id"],))
    if r["reemplaza_a"]:
        resultado["reemplaza"] = bd.fila("SELECT codigo_verif FROM recibo WHERE id = ?", (r["reemplaza_a"],))
    return resultado


def ocultar_cedula(cedula: str) -> str:
    pref, num = cedula.split("-", 1) if "-" in cedula else ("", cedula)
    return f"{pref}-{'*' * max(0, len(num) - 3)}{num[-3:]}"
