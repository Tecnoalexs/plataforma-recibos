"""Portal de la empresa: acceso, trabajadores, nómina, firma, recibos, reportes y facturación."""
from __future__ import annotations

import json
from datetime import date
from decimal import Decimal

from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from .. import bd, configuracion
from ..seguridad import (auditar, clave_valida, crear_codigo_otp, cifrar_clave, verificar_cadena, verificar_codigo_otp,
                        verificar_clave)
from ..servicios import facturacion, nomina, notificaciones
from ..servicios import recibos as rec
from ..servicios.firma import proveedor
from ..comun import avisar, formulario, ip_cliente, prohibido, redirigir, mostrar, requiere

MAX_ARCHIVO = 5 * 1024 * 1024
ROLES = {"admin": "Administrador", "analista": "Analista de nómina", "firmante": "Firmante autorizado"}


# ------------------------------------------------------------------ registro y acceso
async def registro(request: Request):
    """Pantalla /registro: alta de una empresa nueva y de su primer usuario (administrador, analista y firmante a la vez)."""
    if request.method == "GET":
        return mostrar(request, "empresa/registro.html", {"planes": facturacion.PLANES, "datos": {}})
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    d = {k: (datos.get(k) or "").strip() for k in ("rif", "razon_social", "direccion", "plan", "nombre", "correo", "clave")}
    errores = []
    rif = nomina.normalizar_rif(d["rif"])
    if not rif:
        errores.append("RIF inválido (ejemplo: J-12345678-9)")
    elif bd.fila("SELECT 1 FROM empresa WHERE rif = ?", (rif,)):
        errores.append("Ese RIF ya está registrado")
    if len(d["razon_social"]) < 3:
        errores.append("Indica la razón social")
    if d["plan"] not in facturacion.PLAN_POR_CLAVE:
        errores.append("Elige un plan")
    if len(d["nombre"]) < 3:
        errores.append("Indica tu nombre")
    if "@" not in d["correo"]:
        errores.append("Correo inválido")
    elif bd.fila("SELECT 1 FROM usuario WHERE correo = ?", (d["correo"].lower(),)):
        errores.append("Ese correo ya tiene una cuenta")
    if not clave_valida(d["clave"]):
        errores.append("La contraseña debe tener al menos 10 caracteres, con letras y números")
    if errores:
        for e in errores:
            avisar(request, e, "error")
        d.pop("clave")
        return mostrar(request, "empresa/registro.html", {"planes": facturacion.PLANES, "datos": d}, 400)
    plan = facturacion.PLAN_POR_CLAVE[d["plan"]]
    id_empresa, id_usuario = bd.nuevo_id(), bd.nuevo_id()
    with bd.transaccion() as con:
        bd.insertar(con, "empresa", {"id": id_empresa, "rif": rif, "razon_social": d["razon_social"],
                                     "direccion": d["direccion"] or None, "plan": plan.clave,
                                     "linea_base": max(plan.desde, 20), "estado": "activa", "creado_en": bd.ahora()})
        bd.insertar(con, "usuario", {"id": id_usuario, "empresa_id": id_empresa, "nombre": d["nombre"], "correo": d["correo"].lower(),
                                     "clave_cifrada": cifrar_clave(d["clave"]), "roles": "admin,analista,firmante",
                                     "activo": 1, "intentos_fallidos": 0, "creado_en": bd.ahora()})
    auditar(id_empresa, "empresa_registrada", id_usuario, id_empresa, {"plan": plan.clave}, ip_cliente(request))
    avisar(request, "Empresa registrada. Inicia sesión para continuar.")
    return redirigir("/ingresar")


async def ingresar(request: Request):
    """Pantalla /ingresar: primer paso del acceso. Revisa correo y contraseña y envía un código OTP al correo."""
    if request.method == "GET":
        return mostrar(request, "empresa/ingresar.html", {"siguiente": request.query_params.get("siguiente", "/empresa")})
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    correo = (datos.get("correo") or "").strip().lower()
    u = bd.fila("SELECT * FROM usuario WHERE correo = ?", (correo,))
    if u and u["intentos_fallidos"] >= configuracion.MAX_INTENTOS_INGRESO:
        avisar(request, "Cuenta bloqueada por intentos fallidos. Pide al administrador que la desbloquee.", "error")
        return mostrar(request, "empresa/ingresar.html", {"siguiente": "/empresa"}, 401)
    if not u or not u["activo"] or not verificar_clave(datos.get("clave") or "", u["clave_cifrada"]):
        if u:
            bd.ejecutar("UPDATE usuario SET intentos_fallidos = intentos_fallidos + 1 WHERE id = ?", (u["id"],))
        avisar(request, "Correo o contraseña incorrectos", "error")
        return mostrar(request, "empresa/ingresar.html", {"siguiente": "/empresa"}, 401)
    bd.ejecutar("UPDATE usuario SET intentos_fallidos = 0 WHERE id = ?", (u["id"],))
    codigo = crear_codigo_otp("ingreso", u["id"])
    notificaciones.enviar("correo", u["correo"], "Tu código de acceso", f"Tu código de acceso es {codigo}. Vence en 5 minutos.",
                          u["empresa_id"])
    request.session.clear()
    request.session["id_usuario_pendiente"] = u["id"]
    request.session["siguiente"] = datos.get("siguiente") or "/empresa"
    if configuracion.MODO_DEMO:
        request.session["demo_otp"] = codigo
    return redirigir("/ingresar/codigo")


async def ingresar_codigo(request: Request):
    """Pantalla /ingresar/codigo: segundo paso del acceso. Si el código es correcto, abre la sesión."""
    id_usuario = request.session.get("id_usuario_pendiente")
    if not id_usuario:
        return redirigir("/ingresar")
    u = bd.fila("SELECT * FROM usuario WHERE id = ?", (id_usuario,))
    if request.method == "GET":
        return mostrar(request, "empresa/ingresar_codigo.html", {"destino": notificaciones.ocultar(u["correo"]),
                                                             "demo_otp": request.session.get("demo_otp")})
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    ok, mensaje = verificar_codigo_otp("ingreso", id_usuario, datos.get("codigo") or "")
    if not ok:
        avisar(request, mensaje, "error")
        return redirigir("/ingresar/codigo")
    siguiente = request.session.get("siguiente", "/empresa")
    request.session.clear()
    request.session["id_usuario"] = id_usuario
    auditar(u["empresa_id"], "inicio_sesion", id_usuario, None, {}, ip_cliente(request))
    return redirigir(siguiente if siguiente.startswith("/empresa") else "/empresa")


async def salir(request: Request):
    """Cierra la sesión y vuelve a la pantalla de acceso."""
    request.session.clear()
    return redirigir("/ingresar")


# ------------------------------------------------------------------ tablero
def _mes_actual() -> str:
    return date.today().isoformat()[:7]


@requiere()
async def tablero(request: Request):
    """Pantalla /empresa: resumen con trabajadores, recibos enviados, porcentaje confirmado y consumo del mes."""
    t = request.state.filtro_empresa
    empresa = request.state.empresa
    mes = _mes_actual()
    n = facturacion.trabajadores_procesados(empresa["id"], mes)
    cuota = facturacion.calcular_cuota(n, empresa["plan"])
    conteo = {r["estado"]: r["n"] for r in t.filas(
        "SELECT estado, COUNT(*) AS n FROM recibo WHERE empresa_id = :empresa_id GROUP BY estado")}
    enviados = sum(conteo.get(k, 0) for k in ("notificado", "entregado", "confirmado"))
    ctx = {
        "trabajadores": t.fila("SELECT COUNT(*) AS n FROM trabajador WHERE empresa_id = :empresa_id AND fecha_egreso IS NULL")["n"],
        "lotes": t.filas("SELECT * FROM lote_nomina WHERE empresa_id = :empresa_id ORDER BY numero DESC LIMIT 6"),
        "conteo": conteo, "enviados": enviados,
        "pct_confirmado": round(100 * conteo.get("confirmado", 0) / enviados) if enviados else None,
        "pendientes_firma": t.fila("SELECT COUNT(*) AS n FROM lote_nomina WHERE empresa_id = :empresa_id AND estado = 'generado'")["n"],
        "cuota": cuota, "mes": mes,
    }
    return mostrar(request, "empresa/tablero.html", ctx)


# ------------------------------------------------------------------ trabajadores
@requiere("admin", "analista")
async def trabajadores(request: Request):
    """Pantalla /empresa/trabajadores: lista con buscador (GET) y alta de un trabajador a mano (POST)."""
    t = request.state.filtro_empresa
    if request.method == "POST":
        datos = await formulario(request)
        if datos is None:
            return prohibido()
        ced = nomina.normalizar_cedula(datos.get("cedula"))
        wa = nomina.normalizar_whatsapp(datos.get("whatsapp")) if datos.get("whatsapp") else None
        correo = (datos.get("correo") or "").strip() or None
        errores = []
        if not ced:
            errores.append("Cédula inválida (ejemplo: V-12345678)")
        elif t.fila("SELECT 1 FROM trabajador WHERE empresa_id = :empresa_id AND cedula = :c", {"c": ced}):
            errores.append("Ya existe un trabajador con esa cédula")
        if not (datos.get("nombres") or "").strip():
            errores.append("Indica los nombres")
        if not correo and not wa:
            errores.append("Indica correo o WhatsApp para enviarle sus recibos")
        if datos.get("whatsapp") and not wa:
            errores.append("WhatsApp inválido")
        if errores:
            for e in errores:
                avisar(request, e, "error")
        else:
            with bd.transaccion() as con:
                bd.insertar(con, "trabajador", {
                    "id": bd.nuevo_id(), "empresa_id": t.empresa_id, "cedula": ced,
                    "nombres": datos.get("nombres").strip(), "cargo": (datos.get("cargo") or "").strip() or None,
                    "fecha_ingreso": nomina.convertir_fecha(datos.get("fecha_ingreso")), "fecha_egreso": None,
                    "correo": correo, "whatsapp": wa, "creado_en": bd.ahora()})
            auditar(t.empresa_id, "trabajador_creado", request.state.usuario["id"], ced, {}, ip_cliente(request))
            avisar(request, f"Trabajador {ced} registrado")
        return redirigir("/empresa/trabajadores")
    q = (request.query_params.get("q") or "").strip()
    lista = t.filas(
        """SELECT tr.*, (SELECT COUNT(*) FROM recibo r WHERE r.trabajador_id = tr.id) AS recibos
           FROM trabajador tr WHERE tr.empresa_id = :empresa_id
             AND (:q = '' OR tr.cedula LIKE :lq OR tr.nombres LIKE :lq OR tr.cargo LIKE :lq)
           ORDER BY tr.nombres LIMIT 500""", {"q": q, "lq": f"%{q}%"})
    return mostrar(request, "empresa/trabajadores.html", {"lista": lista, "q": q})


@requiere("admin", "analista")
async def trabajador_detalle(request: Request):
    """Ficha de un trabajador con su historial de recibos."""
    t = request.state.filtro_empresa
    tr = t.obtener("trabajador", request.path_params["id"])
    if not tr:
        return mostrar(request, "empresa/no_encontrado.html", status=404)
    recibos = t.filas(
        """SELECT r.*, l.numero, l.periodo_desde, l.periodo_hasta, l.tipo FROM recibo r
           JOIN lote_nomina l ON l.id = r.lote_id WHERE r.empresa_id = :empresa_id AND r.trabajador_id = :tid
           ORDER BY l.periodo_hasta DESC""", {"tid": tr["id"]})
    return mostrar(request, "empresa/trabajador.html", {"t": tr, "recibos": recibos})


@requiere("admin", "analista")
async def importar_trabajadores(request: Request):
    """Importa trabajadores desde Excel o CSV. Si la cédula ya existe, actualiza sus datos."""
    t = request.state.filtro_empresa
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    archivo = datos.get("archivo")
    if not archivo or not getattr(archivo, "filename", ""):
        avisar(request, "Elige un archivo .xlsx o .csv", "error")
        return redirigir("/empresa/trabajadores")
    contenido = await archivo.read()
    try:
        if len(contenido) > MAX_ARCHIVO:
            raise ValueError("El archivo supera 5 MB")
        enc, filas = nomina.leer_tabla(archivo.filename, contenido)
    except ValueError as e:
        avisar(request, str(e), "error")
        return redirigir("/empresa/trabajadores")
    resultado = nomina.validar_trabajadores(enc, filas)
    nuevos = actualizados = 0
    with bd.transaccion() as con:
        for f in resultado.filas_validas:
            existe = con.execute("SELECT id FROM trabajador WHERE empresa_id = ? AND cedula = ?",
                                 (t.empresa_id, f["cedula"])).fetchone()
            if existe:
                con.execute("""UPDATE trabajador SET nombres = ?, cargo = COALESCE(?, cargo),
                               fecha_ingreso = COALESCE(?, fecha_ingreso), correo = COALESCE(?, correo),
                               whatsapp = COALESCE(?, whatsapp) WHERE id = ?""",
                            (f["nombres"], f["cargo"], f["fecha_ingreso"], f["correo"], f["whatsapp"], existe["id"]))
                actualizados += 1
            else:
                bd.insertar(con, "trabajador", {"id": bd.nuevo_id(), "empresa_id": t.empresa_id, **f,
                                                "fecha_egreso": None, "creado_en": bd.ahora()})
                nuevos += 1
    auditar(t.empresa_id, "trabajadores_importados", request.state.usuario["id"], archivo.filename,
            {"nuevos": nuevos, "actualizados": actualizados, "errores": len(resultado.errores)}, ip_cliente(request))
    avisar(request, f"Importación: {nuevos} nuevos, {actualizados} actualizados.")
    for e in resultado.errores[:20]:
        avisar(request, f"Fila {e['fila']}: {e['error']}", "error")
    if len(resultado.errores) > 20:
        avisar(request, f"... y {len(resultado.errores) - 20} errores más", "error")
    return redirigir("/empresa/trabajadores")


# ------------------------------------------------------------------ nómina y lotes
@requiere("admin", "analista")
async def nomina_nueva(request: Request):
    """Pantalla /empresa/nomina/nueva: sube el archivo de nómina, lo valida fila por fila y crea el lote."""
    t = request.state.filtro_empresa
    if request.method == "GET":
        return mostrar(request, "empresa/nomina_nueva.html", {"tipos": nomina.TIPOS_LOTE})
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    desde, hasta = nomina.convertir_fecha(datos.get("periodo_desde")), nomina.convertir_fecha(datos.get("periodo_hasta"))
    tipo = datos.get("tipo")
    tasa = nomina.convertir_monto(datos.get("tasa_bcv")) if datos.get("tasa_bcv") else None
    archivo = datos.get("archivo")
    errores = []
    if not desde or not hasta or desde > hasta:
        errores.append("Revisa el período: la fecha inicial debe ser anterior a la final")
    if tipo not in nomina.TIPOS_LOTE:
        errores.append("Elige el tipo de pago")
    if datos.get("tasa_bcv") and (tasa is None or tasa <= 0):
        errores.append("Tasa BCV inválida")
    if not archivo or not getattr(archivo, "filename", ""):
        errores.append("Adjunta el archivo de nómina")
    contenido = await archivo.read() if archivo and getattr(archivo, "filename", "") else b""
    if len(contenido) > MAX_ARCHIVO:
        errores.append("El archivo supera 5 MB")
    if not errores:
        try:
            enc, filas = nomina.leer_tabla(archivo.filename, contenido)
        except ValueError as e:
            errores.append(str(e))
    if errores:
        for e in errores:
            avisar(request, e, "error")
        return mostrar(request, "empresa/nomina_nueva.html", {"tipos": nomina.TIPOS_LOTE}, 400)
    cedulas = {r["cedula"] for r in t.filas(
        "SELECT cedula FROM trabajador WHERE empresa_id = :empresa_id AND fecha_egreso IS NULL")}
    resultado = nomina.validar_nomina(enc, filas, cedulas, tasa)
    lote_id = rec.crear_lote(t.empresa_id, request.state.usuario["id"], desde, hasta, tipo, tasa,
                             archivo.filename, contenido, resultado)
    auditar(t.empresa_id, "nomina_cargada", request.state.usuario["id"], lote_id,
            {"archivo": archivo.filename, "filas": len(resultado.filas_validas), "errores": len(resultado.errores)}, ip_cliente(request))
    if resultado.ok:
        avisar(request, f"Archivo validado: {len(resultado.filas_validas)} filas sin errores. Ya puedes generar los recibos.")
    else:
        avisar(request, f"El archivo tiene {len(resultado.errores)} error(es). Corrígelos y vuelve a cargarlo.", "error")
    return redirigir(f"/empresa/lotes/{lote_id}")


@requiere()
async def lotes(request: Request):
    """Lista de todos los lotes (cargas de nómina) de la empresa."""
    t = request.state.filtro_empresa
    lista = t.filas(
        """SELECT l.*, (SELECT COUNT(*) FROM recibo r WHERE r.lote_id = l.id) AS recibos,
                  (SELECT COUNT(*) FROM recibo r WHERE r.lote_id = l.id AND r.estado = 'confirmado') AS confirmados
           FROM lote_nomina l WHERE l.empresa_id = :empresa_id ORDER BY l.numero DESC""")
    return mostrar(request, "empresa/lotes.html", {"lista": lista})


@requiere()
async def lote_detalle(request: Request):
    """Detalle de un lote: errores, resumen de montos, recibos y el botón del paso que toca (generar, firmar o notificar)."""
    t = request.state.filtro_empresa
    lote = t.obtener("lote_nomina", request.path_params["id"])
    if not lote:
        return mostrar(request, "empresa/no_encontrado.html", status=404)
    errores = json.loads(lote["errores_json"])
    recibos = t.filas(
        """SELECT r.*, tr.nombres, tr.cedula FROM recibo r JOIN trabajador tr ON tr.id = r.trabajador_id
           WHERE r.empresa_id = :empresa_id AND r.lote_id = :lid ORDER BY tr.nombres""", {"lid": lote["id"]})
    filas = json.loads(lote["filas_json"]) if not recibos else []
    resumen = {"trabajadores": len({f["cedula"] for f in filas}) if filas else len(recibos)}
    totales = {"asig_ves": Decimal(0), "deduc_ves": Decimal(0), "asig_usd": Decimal(0), "deduc_usd": Decimal(0)}
    for r in recibos:
        for k in totales:
            totales[k] += Decimal(r[f"total_{k}"])
    for f in filas:
        k = ("asig_" if f["tipo"] == "asignacion" else "deduc_") + f["moneda"].lower()
        totales[k] += Decimal(f["monto"])
    creador = bd.fila("SELECT nombre FROM usuario WHERE id = ?", (lote["creado_por"],))
    firmante = bd.fila("SELECT nombre FROM usuario WHERE id = ?", (lote["firmado_por"],)) if lote["firmado_por"] else None
    return mostrar(request, "empresa/lote.html", {
        "lote": lote, "errores": [e for e in errores if not e.get("advertencia")],
        "advertencias": [e for e in errores if e.get("advertencia")], "recibos": recibos, "totales": totales,
        "resumen": resumen, "creador": creador, "firmante": firmante,
        "demo_otp": request.session.pop("demo_otp_firma", None), "tipos": nomina.TIPOS_LOTE,
        "es_firmante": "firmante" in request.state.usuario["lista_roles"],
    })


@requiere("admin", "analista")
async def lote_generar(request: Request):
    """Paso 2: crea un recibo en borrador por trabajador."""
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    lid = request.path_params["id"]
    try:
        n = rec.generar_recibos(request.state.filtro_empresa.empresa_id, lid, ip_cliente(request))
        auditar(request.state.filtro_empresa.empresa_id, "recibos_generados", request.state.usuario["id"], lid, {"n": n}, ip_cliente(request))
        avisar(request, f"Se generaron {n} recibos en borrador. Revísalos y envíalos a firma.")
    except rec.ErrorTransicion as e:
        avisar(request, str(e), "error")
    return redirigir(f"/empresa/lotes/{lid}")


@requiere("firmante")
async def lote_solicitar_firma(request: Request):
    """Paso 3a: envía al firmante un código OTP para confirmar la firma del lote."""
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    lid = request.path_params["id"]
    u = request.state.usuario
    lote = request.state.filtro_empresa.obtener("lote_nomina", lid)
    if not lote or lote["estado"] != "generado":
        avisar(request, "Este lote no está listo para firmar", "error")
        return redirigir(f"/empresa/lotes/{lid}")
    codigo = crear_codigo_otp("firma_lote", f"{u['id']}:{lid}")
    notificaciones.enviar("correo", u["correo"], "Código para firmar el lote",
                          f"Código para firmar el lote N.º {lote['numero']}: {codigo}. Vence en 5 minutos.", u["empresa_id"])
    if configuracion.MODO_DEMO:
        request.session["demo_otp_firma"] = codigo
    avisar(request, f"Te enviamos un código a {notificaciones.ocultar(u['correo'])} para confirmar la firma.")
    return redirigir(f"/empresa/lotes/{lid}?firmar=1")


@requiere("firmante")
async def lote_firmar(request: Request):
    """Paso 3b: verifica el código del firmante y firma todos los recibos del lote."""
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    lid = request.path_params["id"]
    u = request.state.usuario
    ok, mensaje = verificar_codigo_otp("firma_lote", f"{u['id']}:{lid}", datos.get("codigo") or "")
    if not ok:
        avisar(request, mensaje, "error")
        return redirigir(f"/empresa/lotes/{lid}?firmar=1")
    try:
        n = rec.firmar_lote(u["empresa_id"], lid, u, ip_cliente(request))
        auditar(u["empresa_id"], "lote_firmado", u["id"], lid, {"recibos": n}, ip_cliente(request))
        avisar(request, f"Lote firmado: {n} recibos con firma electrónica y sello de tiempo.")
    except rec.ErrorTransicion as e:
        avisar(request, str(e), "error")
    return redirigir(f"/empresa/lotes/{lid}")


@requiere("admin", "analista", "firmante")
async def lote_notificar(request: Request):
    """Paso 4: avisa a cada trabajador por WhatsApp y/o correo con el enlace a su recibo."""
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    lid = request.path_params["id"]
    try:
        r = rec.notificar_lote(request.state.filtro_empresa.empresa_id, lid, ip_cliente(request))
        auditar(request.state.filtro_empresa.empresa_id, "lote_notificado", request.state.usuario["id"], lid, r, ip_cliente(request))
        avisar(request, f"Se notificó a {r['enviados']} trabajador(es).")
        if r["sin_contacto"]:
            avisar(request, f"{r['sin_contacto']} trabajador(es) no tienen correo ni WhatsApp.", "error")
    except rec.ErrorTransicion as e:
        avisar(request, str(e), "error")
    return redirigir(f"/empresa/lotes/{lid}")


@requiere("firmante")
async def bandeja_firma(request: Request):
    """Pantalla del firmante: lotes que esperan su firma y datos de su certificado."""
    t = request.state.filtro_empresa
    pendientes = t.filas(
        """SELECT l.*, (SELECT COUNT(*) FROM recibo r WHERE r.lote_id = l.id) AS recibos
           FROM lote_nomina l WHERE l.empresa_id = :empresa_id AND l.estado = 'generado' ORDER BY l.numero""")
    certificado = None
    if hasattr(proveedor(), "info_certificado"):
        certificado = proveedor().info_certificado(request.state.empresa, request.state.usuario["nombre"])
    return mostrar(request, "empresa/firma.html", {"pendientes": pendientes, "certificado": certificado,
                                                   "proveedor": proveedor().nombre})


# ------------------------------------------------------------------ recibos
def _recibo_empresa(request: Request):
    return request.state.filtro_empresa.fila(
        """SELECT r.*, tr.nombres, tr.cedula, tr.cargo, tr.correo, tr.whatsapp, l.numero AS lote_numero,
                  l.periodo_desde, l.periodo_hasta, l.tipo, l.tasa_bcv
           FROM recibo r JOIN trabajador tr ON tr.id = r.trabajador_id JOIN lote_nomina l ON l.id = r.lote_id
           WHERE r.id = :id AND r.empresa_id = :empresa_id""", {"id": request.path_params["id"]})


@requiere()
async def recibo_detalle(request: Request):
    """Detalle de un recibo: conceptos, hash, expediente de evidencias y opción de anular."""
    r = _recibo_empresa(request)
    if not r:
        return mostrar(request, "empresa/no_encontrado.html", status=404)
    t = request.state.filtro_empresa
    evidencias = t.filas("SELECT * FROM evidencia WHERE empresa_id = :empresa_id AND recibo_id = :rid ORDER BY rowid",
                         {"rid": r["id"]})
    cadena_ok = verificar_cadena(evidencias)
    for e in evidencias:
        e["detalle_dict"] = json.loads(e["detalle"])
    lineas = t.filas("SELECT * FROM recibo_linea WHERE empresa_id = :empresa_id AND recibo_id = :rid ORDER BY orden",
                     {"rid": r["id"]})
    return mostrar(request, "empresa/recibo.html", {
        "r": r, "evidencias": evidencias, "lineas": lineas, "cadena_ok": cadena_ok,
        "puede_anular": bool({"admin", "firmante"} & set(request.state.usuario["lista_roles"])) and r["estado"] != "anulado"
                        and r["estado"] != "borrador",
        "reemplazo": bd.fila("SELECT id, codigo_verif FROM recibo WHERE reemplaza_a = ?", (r["id"],)),
    })


@requiere()
async def recibo_pdf(request: Request):
    """Muestra el PDF del recibo dentro del portal de la empresa."""
    r = _recibo_empresa(request)
    ruta = rec.ruta_pdf(r) if r else None
    if not ruta or not ruta.exists():
        return mostrar(request, "empresa/no_encontrado.html", status=404)
    return FileResponse(ruta, media_type="application/pdf", filename=f"recibo-{r['codigo_verif']}.pdf",
                        content_disposition_type="inline")


@requiere("admin", "firmante")
async def recibo_anular(request: Request):
    """Anula un recibo firmado. El motivo es obligatorio; el reemplazo llega en un lote nuevo del mismo período."""
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    rid = request.path_params["id"]
    try:
        rec.anular(request.state.filtro_empresa.empresa_id, rid, datos.get("motivo") or "", request.state.usuario, ip_cliente(request))
        auditar(request.state.filtro_empresa.empresa_id, "recibo_anulado", request.state.usuario["id"], rid,
                {"motivo": datos.get("motivo")}, ip_cliente(request))
        avisar(request, "Recibo anulado. Para reemplazarlo, carga un lote del mismo período y tipo con los datos corregidos.")
    except rec.ErrorTransicion as e:
        avisar(request, str(e), "error")
    return redirigir(f"/empresa/recibos/{rid}")


@requiere()
async def recibo_evidencias(request: Request):
    """Descarga en JSON el expediente de evidencias del recibo (sirve como prueba ante un reclamo)."""
    r = _recibo_empresa(request)
    if not r:
        return JSONResponse({"error": "no encontrado"}, status_code=404)
    t = request.state.filtro_empresa
    evidencias = t.filas("SELECT * FROM evidencia WHERE empresa_id = :empresa_id AND recibo_id = :rid ORDER BY rowid",
                         {"rid": r["id"]})
    firma = t.fila("SELECT proveedor, algoritmo, firmante_nombre, sello_tiempo, certificado_pem, creado_en FROM firma "
                   "WHERE empresa_id = :empresa_id AND recibo_id = :rid", {"rid": r["id"]})
    datos = {
        "recibo": {k: r[k] for k in ("codigo_verif", "estado", "hash_sha256", "firmado_en", "notificado_en",
                                     "entregado_en", "confirmado_en", "observacion", "anulado_motivo")},
        "trabajador": {"nombres": r["nombres"], "cedula": r["cedula"]},
        "empresa": {"razon_social": request.state.empresa["razon_social"], "rif": request.state.empresa["rif"]},
        "firma": firma, "evidencias": evidencias, "cadena_integra": verificar_cadena(evidencias),
        "generado_en": bd.ahora(),
    }
    return JSONResponse(datos, headers={"Content-Disposition": f"attachment; filename=evidencias-{r['codigo_verif']}.json"})


# ------------------------------------------------------------------ usuarios
@requiere("admin")
async def usuarios(request: Request):
    """Pantalla de usuarios: lista (GET) e invitación de un usuario nuevo con sus roles (POST)."""
    t = request.state.filtro_empresa
    if request.method == "POST":
        datos = await formulario(request)
        if datos is None:
            return prohibido()
        correo = (datos.get("correo") or "").strip().lower()
        roles = [r for r in datos.getlist("roles") if r in ROLES]
        nombre = (datos.get("nombre") or "").strip()
        if "@" not in correo or not nombre or not roles:
            avisar(request, "Completa nombre, correo y al menos un rol", "error")
        elif bd.fila("SELECT 1 FROM usuario WHERE correo = ?", (correo,)):
            avisar(request, "Ese correo ya tiene una cuenta", "error")
        else:
            import secrets as _s
            temporal = _s.token_urlsafe(9) + "7a"
            with bd.transaccion() as con:
                bd.insertar(con, "usuario", {"id": bd.nuevo_id(), "empresa_id": t.empresa_id, "nombre": nombre,
                                             "correo": correo, "clave_cifrada": cifrar_clave(temporal),
                                             "roles": ",".join(roles), "activo": 1, "intentos_fallidos": 0,
                                             "creado_en": bd.ahora()})
            notificaciones.enviar("correo", correo, "Te invitaron a la plataforma de recibos",
                                  f"{request.state.usuario['nombre']} te dio acceso. Tu contraseña temporal es {temporal}",
                                  t.empresa_id)
            auditar(t.empresa_id, "usuario_invitado", request.state.usuario["id"], correo, {"roles": roles}, ip_cliente(request))
            avisar(request, f"Invitación enviada a {correo}" + (f" (demo: contraseña temporal {temporal})" if configuracion.MODO_DEMO else ""))
        return redirigir("/empresa/usuarios")
    lista = t.filas("SELECT * FROM usuario WHERE empresa_id = :empresa_id ORDER BY nombre")
    return mostrar(request, "empresa/usuarios.html", {"lista": lista, "roles": ROLES})


# ------------------------------------------------------------------ reportes y facturación
@requiere("admin", "analista")
async def reportes(request: Request):
    """Pantalla de cumplimiento: porcentaje de recibos confirmados por lote y observaciones de los trabajadores."""
    t = request.state.filtro_empresa
    por_lote = t.filas(
        """SELECT l.numero, l.periodo_desde, l.periodo_hasta, l.tipo, l.id,
                  COUNT(r.id) AS total,
                  SUM(r.estado = 'confirmado') AS confirmados,
                  SUM(r.estado IN ('notificado', 'entregado')) AS pendientes,
                  SUM(r.estado = 'anulado') AS anulados,
                  SUM(r.observacion IS NOT NULL) AS observados
           FROM lote_nomina l LEFT JOIN recibo r ON r.lote_id = l.id
           WHERE l.empresa_id = :empresa_id AND l.estado IN ('firmado', 'notificado')
           GROUP BY l.id ORDER BY l.numero DESC""")
    observados = t.filas(
        """SELECT r.id, r.codigo_verif, r.observacion, tr.nombres, tr.cedula, r.confirmado_en FROM recibo r
           JOIN trabajador tr ON tr.id = r.trabajador_id
           WHERE r.empresa_id = :empresa_id AND r.observacion IS NOT NULL ORDER BY r.confirmado_en DESC LIMIT 50""")
    return mostrar(request, "empresa/reportes.html", {"por_lote": por_lote, "observados": observados})


@requiere("admin")
async def facturacion_vista(request: Request):
    """Pantalla de plan y consumo: trabajadores procesados en el mes, plan aplicado y prefactura."""
    empresa = request.state.empresa
    mes = request.query_params.get("mes") or _mes_actual()
    if len(mes) != 7:
        mes = _mes_actual()
    n = facturacion.trabajadores_procesados(empresa["id"], mes)
    cuota = facturacion.calcular_cuota(n, empresa["plan"])
    historial = []
    for r in bd.filas("""SELECT DISTINCT substr(firmado_en, 1, 7) AS mes FROM recibo
                         WHERE empresa_id = ? AND firmado_en IS NOT NULL ORDER BY mes DESC LIMIT 12""", (empresa["id"],)):
        nn = facturacion.trabajadores_procesados(empresa["id"], r["mes"])
        historial.append({"mes": r["mes"], "n": nn, "cuota": facturacion.calcular_cuota(nn, empresa["plan"])})
    return mostrar(request, "empresa/facturacion.html", {
        "mes": mes, "cuota": cuota, "planes": facturacion.PLANES, "historial": historial,
        "plan_contratado": facturacion.PLAN_POR_CLAVE[empresa["plan"]]})


async def plantilla_nomina(request: Request):
    """Descarga la plantilla Excel de nómina."""
    return Response(nomina.plantilla_nomina(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": "attachment; filename=plantilla-nomina.xlsx"})


async def plantilla_trabajadores(request: Request):
    """Descarga la plantilla Excel de trabajadores."""
    return Response(nomina.plantilla_trabajadores(),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": "attachment; filename=plantilla-trabajadores.xlsx"})


rutas = [
    Route("/registro", registro, methods=["GET", "POST"]),
    Route("/ingresar", ingresar, methods=["GET", "POST"]),
    Route("/ingresar/codigo", ingresar_codigo, methods=["GET", "POST"]),
    Route("/salir", salir),
    Route("/empresa", tablero),
    Route("/empresa/trabajadores", trabajadores, methods=["GET", "POST"]),
    Route("/empresa/trabajadores/importar", importar_trabajadores, methods=["POST"]),
    Route("/empresa/trabajadores/{id}", trabajador_detalle),
    Route("/empresa/nomina/nueva", nomina_nueva, methods=["GET", "POST"]),
    Route("/empresa/lotes", lotes),
    Route("/empresa/lotes/{id}", lote_detalle),
    Route("/empresa/lotes/{id}/generar", lote_generar, methods=["POST"]),
    Route("/empresa/lotes/{id}/solicitar-firma", lote_solicitar_firma, methods=["POST"]),
    Route("/empresa/lotes/{id}/firmar", lote_firmar, methods=["POST"]),
    Route("/empresa/lotes/{id}/notificar", lote_notificar, methods=["POST"]),
    Route("/empresa/firma", bandeja_firma),
    Route("/empresa/recibos/{id}", recibo_detalle),
    Route("/empresa/recibos/{id}/pdf", recibo_pdf),
    Route("/empresa/recibos/{id}/anular", recibo_anular, methods=["POST"]),
    Route("/empresa/recibos/{id}/evidencias.json", recibo_evidencias),
    Route("/empresa/usuarios", usuarios, methods=["GET", "POST"]),
    Route("/empresa/reportes", reportes),
    Route("/empresa/facturacion", facturacion_vista),
    Route("/plantillas/nomina.xlsx", plantilla_nomina),
    Route("/plantillas/trabajadores.xlsx", plantilla_trabajadores),
]
