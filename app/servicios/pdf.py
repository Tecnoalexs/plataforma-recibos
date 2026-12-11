"""Generación del PDF del recibo de pago (art. 106 LOTTT)."""
from __future__ import annotations

import io
from decimal import Decimal

from reportlab.graphics import renderPDF
from reportlab.graphics.barcode.qr import QrCodeWidget
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .. import configuracion
from .nomina import TIPOS_LOTE

AZUL = colors.HexColor("#1F4E79")
GRIS = colors.HexColor("#5F6B7A")
LINEA = colors.HexColor("#D5DBE3")


def formato_dinero(valor: Decimal | str | None) -> str:
    """Formato venezolano: 1.234,56"""
    if valor in (None, ""):
        return ""
    d = Decimal(str(valor)).quantize(Decimal("0.01"))
    entero, dec = f"{d:,.2f}".split(".")
    return entero.replace(",", ".") + "," + dec


def formato_fecha(iso: str | None) -> str:
    if not iso:
        return ""
    a, m, d = iso[:10].split("-")
    return f"{d}/{m}/{a}"


def url_verificacion(codigo: str) -> str:
    return f"{configuracion.URL_BASE}/verificar/{codigo}"


def generar_pdf(empresa: dict, trabajador: dict, lote: dict, recibo: dict, lineas: list[dict],
                firma: dict | None = None, reemplaza_codigo: str | None = None) -> bytes:
    """`firma` = {"firmante": str, "fecha": iso, "proveedor": str}. Sin firma, sale como BORRADOR."""
    memoria = io.BytesIO()
    documento = SimpleDocTemplate(memoria, pagesize=letter, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=34 * mm,
                            title=f"Recibo de pago {recibo['codigo_verif']}", author=empresa["razon_social"],
                            subject="Recibo de pago - art. 106 LOTTT", creator="Plataforma de recibos")
    estilos = getSampleStyleSheet()
    normal = ParagraphStyle("n", parent=estilos["Normal"], fontName="Helvetica", fontSize=9, leading=12)
    peque = ParagraphStyle("p", parent=normal, fontSize=7.5, leading=10, textColor=GRIS)
    titulo = ParagraphStyle("t", parent=normal, fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=AZUL)
    derecha = ParagraphStyle("d", parent=normal, alignment=TA_RIGHT)

    tasa = Decimal(lote["tasa_bcv"]) if lote.get("tasa_bcv") else None
    elementos = []
    cabecera = Table([
        [Paragraph(f"<b>{empresa['razon_social']}</b><br/>RIF {empresa['rif']}<br/>{empresa.get('direccion') or ''}", normal),
         Paragraph(f"<font size=14 color='#1F4E79'><b>RECIBO DE PAGO</b></font><br/>N.º {recibo['codigo_verif']}<br/>"
                   f"Emitido: {formato_fecha(firma['fecha'] if firma else recibo['creado_en'])}", derecha)],
    ], colWidths=[95 * mm, 85 * mm])
    cabecera.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
    elementos += [cabecera, Spacer(1, 4 * mm)]

    datos = Table([
        ["Trabajador", trabajador["nombres"], "Cédula", trabajador["cedula"]],
        ["Cargo", trabajador.get("cargo") or "", "Fecha de ingreso", formato_fecha(trabajador.get("fecha_ingreso"))],
        ["Período", f"{formato_fecha(lote['periodo_desde'])} al {formato_fecha(lote['periodo_hasta'])}",
         "Tipo de pago", TIPOS_LOTE.get(lote["tipo"], lote["tipo"])],
    ], colWidths=[24 * mm, 76 * mm, 30 * mm, 50 * mm])
    datos.setStyle(TableStyle([
        ("FONT", (0, 0), (-1, -1), "Helvetica", 9),
        ("FONT", (0, 0), (0, -1), "Helvetica-Bold", 8.5), ("FONT", (2, 0), (2, -1), "Helvetica-Bold", 8.5),
        ("TEXTCOLOR", (0, 0), (0, -1), GRIS), ("TEXTCOLOR", (2, 0), (2, -1), GRIS),
        ("BOX", (0, 0), (-1, -1), 0.6, LINEA), ("INNERGRID", (0, 0), (-1, -1), 0.4, LINEA),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elementos += [datos, Spacer(1, 5 * mm)]

    filas = [["Cód.", "Concepto", "Asignación Bs", "Deducción Bs", "Asignación US$", "Deducción US$"]]
    totales = {("asignacion", "VES"): Decimal(0), ("deduccion", "VES"): Decimal(0),
           ("asignacion", "USD"): Decimal(0), ("deduccion", "USD"): Decimal(0)}
    for ln in sorted(lineas, key=lambda x: (x["tipo"] != "asignacion", x["orden"])):
        m = Decimal(ln["monto"])
        totales[(ln["tipo"], ln["moneda"])] += m
        celdas = {("asignacion", "VES"): 2, ("deduccion", "VES"): 3, ("asignacion", "USD"): 4, ("deduccion", "USD"): 5}
        fila = [ln["codigo"], Paragraph(ln["descripcion"], normal), "", "", "", ""]
        fila[celdas[(ln["tipo"], ln["moneda"])]] = formato_dinero(m)
        filas.append(fila)
    filas.append(["", "Totales", formato_dinero(totales[("asignacion", "VES")]), formato_dinero(totales[("deduccion", "VES")]),
                  formato_dinero(totales[("asignacion", "USD")]), formato_dinero(totales[("deduccion", "USD")])])
    neto_ves = totales[("asignacion", "VES")] - totales[("deduccion", "VES")]
    neto_usd = totales[("asignacion", "USD")] - totales[("deduccion", "USD")]
    t = Table(filas, colWidths=[13 * mm, 63 * mm, 26 * mm, 26 * mm, 26 * mm, 26 * mm], repeatRows=1)
    t.setStyle(TableStyle([
        ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8), ("BACKGROUND", (0, 0), (-1, 0), AZUL),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONT", (0, 1), (-1, -1), "Helvetica", 9),
        ("ALIGN", (2, 0), (-1, -1), "RIGHT"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 1), (-1, -2), 0.3, LINEA), ("FONT", (0, -1), (-1, -1), "Helvetica-Bold", 9),
        ("LINEABOVE", (0, -1), (-1, -1), 0.8, AZUL), ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    elementos += [t, Spacer(1, 4 * mm)]

    neto = [["Neto a pagar en bolívares", f"Bs {formato_dinero(neto_ves)}"], ["Neto a pagar en dólares", f"US$ {formato_dinero(neto_usd)}"]]
    if tasa:
        neto.append([f"Tasa BCV aplicada (Bs por US$)", formato_dinero(tasa)])
        neto.append(["Equivalente total en bolívares", f"Bs {formato_dinero(neto_ves + neto_usd * tasa)}"])
    tn = Table(neto, colWidths=[120 * mm, 60 * mm])
    tn.setStyle(TableStyle([
        ("FONT", (0, 0), (-1, -1), "Helvetica", 9.5), ("FONT", (1, 0), (1, 1), "Helvetica-Bold", 10.5),
        ("ALIGN", (1, 0), (1, -1), "RIGHT"), ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F2F5F9")),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elementos += [tn, Spacer(1, 6 * mm)]

    if reemplaza_codigo:
        elementos += [Paragraph(f"<b>Este recibo reemplaza al recibo N.º {reemplaza_codigo}, que fue anulado.</b>", normal),
              Spacer(1, 3 * mm)]
    if firma:
        elementos.append(Paragraph(
            f"<b>Firmado electrónicamente</b> por {firma['firmante']} en nombre de {empresa['razon_social']} "
            f"el {formato_fecha(firma['fecha'])} a las {firma['fecha'][11:16]} UTC. Proveedor de certificación: {firma['proveedor']}.",
            normal))
        elementos.append(Spacer(1, 2 * mm))
    elementos.append(Paragraph(
        "Recibo emitido conforme al artículo 106 de la Ley Orgánica del Trabajo, los Trabajadores y las Trabajadoras. "
        "Documento electrónico con la eficacia probatoria que le otorga el Decreto con Fuerza de Ley sobre Mensajes de "
        "Datos y Firmas Electrónicas. Confirmar la recepción de este recibo no implica aceptar su contenido ni renunciar "
        "a reclamar cualquier diferencia.", peque))

    url = url_verificacion(recibo["codigo_verif"])

    def pie(canvas, _doc):
        canvas.saveState()
        if not firma:
            canvas.setFont("Helvetica-Bold", 54)
            canvas.setFillColor(colors.Color(0.85, 0.2, 0.2, alpha=0.12))
            canvas.translate(letter[0] / 2, letter[1] / 2)
            canvas.rotate(35)
            canvas.drawCentredString(0, 0, "BORRADOR - SIN FIRMA")
            canvas.restoreState()
            canvas.saveState()
        qr = QrCodeWidget(url)
        b = qr.getBounds()
        tam = 24 * mm
        d = Drawing(tam, tam, transform=[tam / (b[2] - b[0]), 0, 0, tam / (b[3] - b[1]), 0, 0])
        d.add(qr)
        renderPDF.draw(d, canvas, letter[0] - 18 * mm - tam, 6 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GRIS)
        canvas.drawString(18 * mm, 22 * mm, "Verifica la autenticidad de este recibo escaneando el código QR o en:")
        canvas.drawString(18 * mm, 18 * mm, url)
        canvas.drawString(18 * mm, 12 * mm, f"Código de verificación: {recibo['codigo_verif']}")
        canvas.restoreState()

    documento.build(elementos, onFirstPage=pie, onLaterPages=pie)
    return memoria.getvalue()
