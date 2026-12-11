"""Lectura y validación de archivos de nómina y de trabajadores (Excel o CSV)."""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font, PatternFill

COLUMNAS_NOMINA = ["cedula", "codigo_concepto", "descripcion", "tipo", "moneda", "monto"]
COLUMNAS_TRABAJADORES = ["cedula", "nombres", "cargo", "fecha_ingreso", "correo", "whatsapp"]
TIPOS_LOTE = {
    "semanal": "Semanal", "quincenal": "Quincenal", "mensual": "Mensual",
    "vacaciones": "Vacaciones", "utilidades": "Utilidades", "especial": "Especial",
}

_RE_CEDULA = re.compile(r"^([VE])[-\s.]?(\d{5,9})$")
_RE_RIF = re.compile(r"^([JGVEPC])[-\s]?(\d{8})[-\s]?(\d)$")
_RE_CORREO = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def normalizar_cedula(valor: Any) -> str | None:
    """Acepta 'V12345678', 'v-12.345.678', '12345678' (asume V)."""
    s = str(valor or "").strip().upper().replace(".", "")
    if s.isdigit():
        s = "V" + s
    m = _RE_CEDULA.match(s)
    return f"{m.group(1)}-{int(m.group(2))}" if m else None


def normalizar_rif(valor: Any) -> str | None:
    s = str(valor or "").strip().upper()
    m = _RE_RIF.match(s)
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else None


def normalizar_whatsapp(valor: Any) -> str | None:
    s = re.sub(r"[^\d+]", "", str(valor or ""))
    if not s:
        return None
    if s.startswith("0") and len(s) == 11:        # 04141234567 → +584141234567
        s = "+58" + s[1:]
    elif s.startswith("58") and len(s) == 12:
        s = "+" + s
    elif not s.startswith("+"):
        s = "+" + s
    return s if 10 <= len(s) <= 16 else None


def convertir_monto(valor: Any) -> Decimal | None:
    """Acepta 1234.56, '1.234,56', '1234,56' y números de Excel."""
    if valor is None or valor == "":
        return None
    if isinstance(valor, (int, float, Decimal)):
        try:
            return Decimal(str(valor)).quantize(Decimal("0.01"))
        except InvalidOperation:
            return None
    s = str(valor).strip().replace(" ", "")
    if "," in s and "." in s:
        s = s.replace(".", "").replace(",", ".") if s.rfind(",") > s.rfind(".") else s.replace(",", "")
    elif "," in s:
        s = s.replace(",", ".")
    try:
        return Decimal(s).quantize(Decimal("0.01"))
    except InvalidOperation:
        return None


def convertir_fecha(valor: Any) -> str | None:
    if valor in (None, ""):
        return None
    if isinstance(valor, datetime):
        return valor.date().isoformat()
    if isinstance(valor, date):
        return valor.isoformat()
    s = str(valor).strip()
    for formato_dinero in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(s, formato_dinero).date().isoformat()
        except ValueError:
            pass
    return None


def leer_tabla(nombre: str, contenido: bytes) -> tuple[list[str], list[list[Any]]]:
    """Devuelve (encabezados normalizados, filas) desde .xlsx o .csv."""
    nombre = nombre.lower()
    if nombre.endswith(".xlsx"):
        libro = load_workbook(io.BytesIO(contenido), read_only=True, data_only=True)
        hoja = libro.worksheets[0]
        filas = [list(r) for r in hoja.iter_rows(values_only=True)]
    elif nombre.endswith(".csv"):
        texto = contenido.decode("utf-8-sig", errors="replace")
        delim = ";" if texto.count(";") > texto.count(",") else ","
        filas = [list(r) for r in csv.reader(io.StringIO(texto), delimiter=delim)]
    else:
        raise ValueError("Formato no soportado. Usa .xlsx o .csv")
    filas = [f for f in filas if any(c not in (None, "") for c in f)]
    if not filas:
        raise ValueError("El archivo está vacío")
    encabezados = [str(c or "").strip().lower().replace(" ", "_") for c in filas[0]]
    return encabezados, filas[1:]


@dataclass
class ResultadoNomina:
    filas_validas: list[dict] = field(default_factory=list)
    errores: list[dict] = field(default_factory=list)
    advertencias: list[dict] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errores


def validar_nomina(encabezados: list[str], filas: list[list[Any]], cedulas_registradas: set[str],
                   tasa_bcv: Decimal | None) -> ResultadoNomina:
    resultado = ResultadoNomina()
    faltan = [c for c in COLUMNAS_NOMINA if c not in encabezados]
    if faltan:
        resultado.errores.append({"fila": 1, "error": f"Faltan columnas: {', '.join(faltan)}"})
        return resultado
    idx = {c: encabezados.index(c) for c in COLUMNAS_NOMINA}
    vistos: set[tuple] = set()
    hay_usd = False
    for i, f in enumerate(filas, start=2):
        def v(col):
            j = idx[col]
            return f[j] if j < len(f) else None

        errores = []
        ced = normalizar_cedula(v("cedula"))
        if not ced:
            errores.append("cédula inválida")
        elif ced not in cedulas_registradas:
            errores.append(f"la cédula {ced} no está registrada como trabajador")
        codigo = str(v("codigo_concepto") or "").strip()
        if not codigo:
            errores.append("falta código de concepto")
        desc = str(v("descripcion") or "").strip()
        if not desc:
            errores.append("falta descripción")
        tipo = str(v("tipo") or "").strip().upper()[:1]
        if tipo not in ("A", "D"):
            errores.append("tipo debe ser A (asignación) o D (deducción)")
        moneda = str(v("moneda") or "").strip().upper()
        if moneda in ("BS", "BS.", "VEF"):
            moneda = "VES"
        if moneda not in ("VES", "USD"):
            errores.append("moneda debe ser VES o USD")
        monto = convertir_monto(v("monto"))
        if monto is None:
            errores.append("monto inválido")
        elif monto <= 0:
            errores.append("el monto debe ser mayor que cero")
        if errores:
            resultado.errores.append({"fila": i, "cedula": str(v("cedula") or ""), "error": "; ".join(errores)})
            continue
        clave = (ced, codigo, moneda)
        if clave in vistos:
            resultado.advertencias.append({"fila": i, "cedula": ced, "error": f"concepto {codigo} repetido para el mismo trabajador"})
        vistos.add(clave)
        hay_usd = hay_usd or moneda == "USD"
        resultado.filas_validas.append({
            "fila": i, "cedula": ced, "codigo": codigo, "descripcion": desc,
            "tipo": "asignacion" if tipo == "A" else "deduccion", "moneda": moneda, "monto": str(monto),
        })
    if not filas:
        resultado.errores.append({"fila": 2, "error": "El archivo no tiene filas de datos"})
    if hay_usd and not tasa_bcv:
        resultado.errores.append({"fila": 0, "error": "Hay montos en USD: indica la tasa BCV del día del pago"})
    # Netos negativos por trabajador
    netos: dict[tuple, Decimal] = {}
    for r in resultado.filas_validas:
        k = (r["cedula"], r["moneda"])
        signo = 1 if r["tipo"] == "asignacion" else -1
        netos[k] = netos.get(k, Decimal("0")) + signo * Decimal(r["monto"])
    for (ced, mon), neto in netos.items():
        if neto < 0:
            resultado.errores.append({"fila": 0, "cedula": ced, "error": f"el neto en {mon} es negativo ({neto})"})
    return resultado


def validar_trabajadores(encabezados: list[str], filas: list[list[Any]]) -> ResultadoNomina:
    resultado = ResultadoNomina()
    obligatorias = ["cedula", "nombres"]
    faltan = [c for c in obligatorias if c not in encabezados]
    if faltan:
        resultado.errores.append({"fila": 1, "error": f"Faltan columnas: {', '.join(faltan)}"})
        return resultado
    idx = {c: encabezados.index(c) for c in COLUMNAS_TRABAJADORES if c in encabezados}
    vistos = set()
    for i, f in enumerate(filas, start=2):
        def v(col):
            j = idx.get(col)
            return f[j] if j is not None and j < len(f) else None

        errores = []
        ced = normalizar_cedula(v("cedula"))
        if not ced:
            errores.append("cédula inválida")
        elif ced in vistos:
            errores.append("cédula repetida en el archivo")
        nombres = str(v("nombres") or "").strip()
        if not nombres:
            errores.append("faltan nombres")
        correo = str(v("correo") or "").strip() or None
        if correo and not _RE_CORREO.match(correo):
            errores.append("correo inválido")
        wa_raw = v("whatsapp")
        wa = normalizar_whatsapp(wa_raw) if wa_raw not in (None, "") else None
        if wa_raw not in (None, "") and not wa:
            errores.append("WhatsApp inválido")
        if not correo and not wa:
            errores.append("se necesita correo o WhatsApp para enviarle sus recibos")
        fecha = convertir_fecha(v("fecha_ingreso"))
        if v("fecha_ingreso") not in (None, "") and not fecha:
            errores.append("fecha de ingreso inválida (usa AAAA-MM-DD o DD/MM/AAAA)")
        if errores:
            resultado.errores.append({"fila": i, "cedula": str(v("cedula") or ""), "error": "; ".join(errores)})
            continue
        vistos.add(ced)
        resultado.filas_validas.append({
            "cedula": ced, "nombres": nombres, "cargo": str(v("cargo") or "").strip() or None,
            "fecha_ingreso": fecha, "correo": correo, "whatsapp": wa,
        })
    return resultado


def _plantilla(columnas: list[str], ejemplos: list[list[Any]], notas: list[str]) -> bytes:
    libro = Workbook()
    hoja = libro.active
    hoja.title = "datos"
    hoja.append(columnas)
    for c in hoja[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="1F4E79")
    for e in ejemplos:
        hoja.append(e)
    for col in hoja.columns:
        hoja.column_dimensions[col[0].column_letter].width = 22
    ayuda = libro.create_sheet("instrucciones")
    for n in notas:
        ayuda.append([n])
    ayuda.column_dimensions["A"].width = 100
    memoria = io.BytesIO()
    libro.save(memoria)
    return memoria.getvalue()


def plantilla_nomina() -> bytes:
    return _plantilla(
        COLUMNAS_NOMINA,
        [
            ["V-12345678", "001", "Salario básico", "A", "VES", 1300.00],
            ["V-12345678", "010", "Bono de alimentación (cestaticket)", "A", "USD", 40.00],
            ["V-12345678", "020", "Bono de guerra económica", "A", "USD", 60.00],
            ["V-12345678", "101", "S.S.O. 4%", "D", "VES", 52.00],
            ["V-12345678", "102", "Régimen Prestacional de Empleo 0,5%", "D", "VES", 6.50],
            ["V-12345678", "103", "FAOV 1%", "D", "VES", 13.00],
        ],
        [
            "Una fila por trabajador y concepto.",
            "cedula: V-12345678 o E-12345678. Debe estar registrada en Trabajadores.",
            "tipo: A = asignación, D = deducción.",
            "moneda: VES o USD. Si hay montos en USD, indica la tasa BCV al cargar.",
            "monto: positivo, con punto o coma decimal.",
            "Los conceptos y porcentajes del ejemplo son ilustrativos: usa los de tu nómina.",
        ],
    )


def plantilla_trabajadores() -> bytes:
    return _plantilla(
        COLUMNAS_TRABAJADORES,
        [["V-12345678", "María José Pérez", "Analista de ventas", "2023-03-01", "maria@correo.com", "+584141234567"]],
        [
            "cedula y nombres son obligatorios.",
            "Indica al menos correo o WhatsApp: por ahí recibirá sus recibos.",
            "fecha_ingreso: AAAA-MM-DD o DD/MM/AAAA.",
            "Si la cédula ya existe, se actualizan sus datos.",
        ],
    )
