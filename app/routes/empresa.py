"""Portal de la empresa: acceso, trabajadores, nómina, firma, recibos, reportes y facturación."""
from __future__ import annotations

import json
from datetime import date
from decimal import Decimal

from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from .. import config, db
from ..security import (auditar, clave_valida, crear_otp, hash_password, verificar_cadena, verificar_otp,
                        verificar_password)
from ..services import facturacion, nomina, notificaciones
from ..services import recibos as rec
from ..services.firma import proveedor
from ..web import flash, formulario, ip, prohibido, redirigir, render, requiere

MAX_ARCHIVO = 5 * 1024 * 1024
ROLES = {"admin": "Administrador", "analista": "Analista de nómina", "firmante": "Firmante autorizado"}


# ------------------------------------------------------------------ registro y acceso
async def registro(request: Request):
    if request.method == "GET":
        return render(request, "empresa/registro.html", {"planes": facturacion.PLANES, "datos": {}})
    form = await formulario(request)
    if form is None:
        return prohibido()
    d = {k: (form.get(k) or "").strip() for k in ("rif", "razon_social", "direccion", "plan", "nombre", "correo", "clave")}
    errores = []
    rif = nomina.normalizar_rif(d["rif"])
    if not rif:
        errores.append("RIF inválido (ejemplo: J-12345678-9)")
    elif db.fila("SELECT 1 FROM empresa WHERE rif = ?", (rif,)):
        errores.append("Ese RIF ya está registrado")
    if len(d["razon_social"]) < 3:
        errores.append("Indica la razón social")
    if d["plan"] not in facturacion.PLAN_POR_CLAVE:
        errores.append("Elige un plan")
    if len(d["nombre"]) < 3:
        errores.append("Indica tu nombre")
    if "@" not in d["correo"]:
        errores.append("Correo inválido")
    elif db.fila("SELECT 1 FROM usuario WHERE correo = ?", (d["correo"].lower(),)):
        errores.append("Ese correo ya tiene una cuenta")
    if not clave_valida(d["clave"]):
        errores.append("La contraseña debe tener al menos 10 caracteres, con letras y números")
    if errores:
        for e in errores:
            flash(request, e, "error")
        d.pop("clave")
        return render(request, "empresa/registro.html", {"planes": facturacion.PLANES, "datos": d}, 400)
    plan = facturacion.PLAN_POR_CLAVE[d["plan"]]
    eid, uid = db.nuevo_id(), db.nuevo_id()
    with db.tx() as con:
        db.insertar(con, "empresa", {"id": eid, "rif": rif, "razon_social": d["razon_social"],
                                     "direccion": d["direccion"] or None, "plan": plan.clave,
                                     "linea_base": max(plan.desde, 20), "estado": "activa", "creado_en": db.ahora()})
        db.insertar(con, "usuario", {"id": uid, "empresa_id": eid, "nombre": d["nombre"], "correo": d["correo"].lower(),
                                     "pass_hash": hash_password(d["clave"]), "roles": "admin,analista,firmante",
                                     "activo": 1, "intentos_fallidos": 0, "creado_en": db.ahora()})
    auditar(eid, "empresa_registrada", uid, eid, {"plan": plan.clave}, ip(request))
    flash(request, "Empresa registrada. Inicia sesión para continuar.")
    return redirigir("/login")


async def login(request: Request):
    if request.method == "GET":
        return render(request, "empresa/login.html", {"siguiente": request.query_params.get("siguiente", "/app")})
    form = await formulario(request)
    if form is None:
        return prohibido()
    correo = (form.get("correo") or "").strip().lower()
    u = db.fila("SELECT * FROM usuario WHERE correo = ?", (correo,))
    if u and u["intentos_fallidos"] >= config.LOGIN_MAX_INTENTOS:
        flash(request, "Cuenta bloqueada por intentos fallidos. Pide al administrador que la desbloquee.", "error")
        return render(request, "empresa/login.html", {"siguiente": "/app"}, 401)
    if not u or not u["activo"] or not verificar_password(form.get("clave") or "", u["pass_hash"]):
        if u:
            db.ejecutar("UPDATE usuario SET intentos_fallidos = intentos_fallidos + 1 WHERE id = ?", (u["id"],))
        flash(request, "Correo o contraseña incorrectos", "error")
        return render(request, "empresa/login.html", {"siguiente": "/app"}, 401)
    db.ejecutar("UPDATE usuario SET intentos_fallidos = 0 WHERE id = ?", (u["id"],))
    codigo = crear_otp("login", u["id"])
    notificaciones.enviar("correo", u["correo"], "Tu código de acceso", f"Tu código de acceso es {codigo}. Vence en 5 minutos.",
                          u["empresa_id"])
    request.session.clear()
    request.session["pendiente_uid"] = u["id"]
    request.session["siguiente"] = form.get("siguiente") or "/app"
    if config.DEMO:
        request.session["demo_otp"] = codigo
    return redirigir("/login/codigo")


async def login_codigo(request: Request):
    uid = request.session.get("pendiente_uid")
    if not uid:
        return redirigir("/login")
    u = db.fila("SELECT * FROM usuario WHERE id = ?", (uid,))
    if request.method == "GET":
        return render(request, "empresa/login_codigo.html", {"destino": notificaciones.ocultar(u["correo"]),
                                                             "demo_otp": request.session.get("demo_otp")})
    form = await formulario(request)
    if form is None:
        return prohibido()
    ok, msg = verificar_otp("login", uid, form.get("codigo") or "")
    if not ok:
        flash(request, msg, "error")
        return redirigir("/login/codigo")
    siguiente = request.session.get("siguiente", "/app")
    request.session.clear()
    request.session["uid"] = uid
    auditar(u["empresa_id"], "inicio_sesion", uid, None, {}, ip(request))
    return redirigir(siguiente if siguiente.startswith("/app") else "/app")


async def salir(request: Request):
    request.session.clear()
    return redirigir("/login")


# ------------------------------------------------------------------ tablero
def _mes_actual() -> str:
    return date.today().isoformat()[:7]


@requiere()
async def tablero(request: Request):
    t = request.state.tenant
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
    return render(request, "empresa/tablero.html", ctx)


# ------------------------------------------------------------------ trabajadores
@requiere("admin", "analista")
async def trabajadores(request: Request):
    t = request.state.tenant
    if request.method == "POST":
        form = await formulario(request)
        if form is None:
            return prohibido()
        ced = nomina.normalizar_cedula(form.get("cedula"))
        wa = nomina.normalizar_whatsapp(form.get("whatsapp")) if form.get("whatsapp") else None
        correo = (form.get("correo") or "").strip() or None
        errores = []
        if not ced:
            errores.append("Cédula inválida (ejemplo: V-12345678)")
        elif t.fila("SELECT 1 FROM trabajador WHERE empresa_id = :empresa_id AND cedula = :c", {"c": ced}):
            errores.append("Ya existe un trabajador con esa cédula")
        if not (form.get("nombres") or "").strip():
            errores.append("Indica los nombres")
        if not correo and not wa:
            errores.append("Indica correo o WhatsApp para enviarle sus recibos")
        if form.get("whatsapp") and not wa:
            errores.append("WhatsApp inválido")
        if errores:
            for e in errores:
                flash(request, e, "error")
        else:
            with db.tx() as con:
                db.insertar(con, "trabajador", {
                    "id": db.nuevo_id(), "empresa_id": t.empresa_id, "cedula": ced,
                    "nombres": form.get("nombres").strip(), "cargo": (form.get("cargo") or "").strip() or None,
                    "fecha_ingreso": nomina.parse_fecha(form.get("fecha_ingreso")), "fecha_egreso": None,
                    "correo": correo, "whatsapp": wa, "creado_en": db.ahora()})
            auditar(t.empresa_id, "trabajador_creado", request.state.usuario["id"], ced, {}, ip(request))
            flash(request, f"Trabajador {ced} registrado")
        return redirigir("/app/trabajadores")
    q = (request.query_params.get("q") or "").strip()
    lista = t.filas(
        """SELECT tr.*, (SELECT COUNT(*) FROM recibo r WHERE r.trabajador_id = tr.id) AS recibos
           FROM trabajador tr WHERE tr.empresa_id = :empresa_id
             AND (:q = '' OR tr.cedula LIKE :lq OR tr.nombres LIKE :lq OR tr.cargo LIKE :lq)
           ORDER BY tr.nombres LIMIT 500""", {"q": q, "lq": f"%{q}%"})
    return render(request, "empresa/trabajadores.html", {"lista": lista, "q": q})


@requiere("admin", "analista")
async def trabajador_detalle(request: Request):
    t = request.state.tenant
    tr = t.obtener("trabajador", request.path_params["id"])
    if not tr:
        return render(request, "empresa/no_encontrado.html", status=404)
    recibos = t.filas(
        """SELECT r.*, l.numero, l.periodo_desde, l.periodo_hasta, l.tipo FROM recibo r
           JOIN lote_nomina l ON l.id = r.lote_id WHERE r.empresa_id = :empresa_id AND r.trabajador_id = :tid
           ORDER BY l.periodo_hasta DESC""", {"tid": tr["id"]})
    return render(request, "empresa/trabajador.html", {"t": tr, "recibos": recibos})


@requiere("admin", "analista")
async def importar_trabajadores(request: Request):
    t = request.state.tenant
    form = await formulario(request)
    if form is None:
        return prohibido()
    archivo = form.get("archivo")
    if not archivo or not getattr(archivo, "filename", ""):
        flash(request, "Elige un archivo .xlsx o .csv", "error")
        return redirigir("/app/trabajadores")
    contenido = await archivo.read()
    try:
        if len(contenido) > MAX_ARCHIVO:
            raise ValueError("El archivo supera 5 MB")
        enc, filas = nomina.leer_tabla(archivo.filename, contenido)
    except ValueError as e:
        flash(request, str(e), "error")
        return redirigir("/app/trabajadores")
    res = nomina.validar_trabajadores(enc, filas)
    nuevos = actualizados = 0
    with db.tx() as con:
        for f in res.filas_validas:
            existe = con.execute("SELECT id FROM trabajador WHERE empresa_id = ? AND cedula = ?",
                                 (t.empresa_id, f["cedula"])).fetchone()
            if existe:
                con.execute("""UPDATE trabajador SET nombres = ?, cargo = COALESCE(?, cargo),
                               fecha_ingreso = COALESCE(?, fecha_ingreso), correo = COALESCE(?, correo),
                               whatsapp = COALESCE(?, whatsapp) WHERE id = ?""",
                            (f["nombres"], f["cargo"], f["fecha_ingreso"], f["correo"], f["whatsapp"], existe["id"]))
                actualizados += 1
            else:
                db.insertar(con, "trabajador", {"id": db.nuevo_id(), "empresa_id": t.empresa_id, **f,
                                                "fecha_egreso": None, "creado_en": db.ahora()})
                nuevos += 1
    auditar(t.empresa_id, "trabajadores_importados", request.state.usuario["id"], archivo.filename,
            {"nuevos": nuevos, "actualizados": actualizados, "errores": len(res.errores)}, ip(request))
    flash(request, f"Importación: {nuevos} nuevos, {actualizados} actualizados.")
    for e in res.errores[:20]:
        flash(request, f"Fila {e['fila']}: {e['error']}", "error")
    if len(res.errores) > 20:
        flash(request, f"... y {len(res.errores) - 20} errores más", "error")
    return redirigir("/app/trabajadores")


# ------------------------------------------------------------------ nómina y lotes
@requiere("admin", "analista")
async def nomina_nueva(request: Request):
    t = request.state.tenant
    if request.method == "GET":
        return render(request, "empresa/nomina_nueva.html", {"tipos": nomina.TIPOS_LOTE})
    form = await formulario(request)
    if form is None:
        return prohibido()
    desde, hasta = nomina.parse_fecha(form.get("periodo_desde")), nomina.parse_fecha(form.get("periodo_hasta"))
    tipo = form.get("tipo")
    tasa = nomina.parse_monto(form.get("tasa_bcv")) if form.get("tasa_bcv") else None
    archivo = form.get("archivo")
    errores = []
    if not desde or not hasta or desde > hasta:
        errores.append("Revisa el período: la fecha inicial debe ser anterior a la final")
    if tipo not in nomina.TIPOS_LOTE:
        errores.append("Elige el tipo de pago")
    if form.get("tasa_bcv") and (tasa is None or tasa <= 0):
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
            flash(request, e, "error")
        return render(request, "empresa/nomina_nueva.html", {"tipos": nomina.TIPOS_LOTE}, 400)
    cedulas = {r["cedula"] for r in t.filas(
        "SELECT cedula FROM trabajador WHERE empresa_id = :empresa_id AND fecha_egreso IS NULL")}
    res = nomina.validar_nomina(enc, filas, cedulas, tasa)
    lote_id = rec.crear_lote(t.empresa_id, request.state.usuario["id"], desde, hasta, tipo, tasa,
                             archivo.filename, contenido, res)
    auditar(t.empresa_id, "nomina_cargada", request.state.usuario["id"], lote_id,
            {"archivo": archivo.filename, "filas": len(res.filas_validas), "errores": len(res.errores)}, ip(request))
    if res.ok:
        flash(request, f"Archivo validado: {len(res.filas_validas)} filas sin errores. Ya puedes generar los recibos.")
    else:
        flash(request, f"El archivo tiene {len(res.errores)} error(es). Corrígelos y vuelve a cargarlo.", "error")
    return redirigir(f"/app/lotes/{lote_id}")


@requiere()
async def lotes(request: Request):
    t = request.state.tenant
    lista = t.filas(
        """SELECT l.*, (SELECT COUNT(*) FROM recibo r WHERE r.lote_id = l.id) AS recibos,
                  (SELECT COUNT(*) FROM recibo r WHERE r.lote_id = l.id AND r.estado = 'confirmado') AS confirmados
           FROM lote_nomina l WHERE l.empresa_id = :empresa_id ORDER BY l.numero DESC""")
    return render(request, "empresa/lotes.html", {"lista": lista})


@requiere()
async def lote_detalle(request: Request):
    t = request.state.tenant
    lote = t.obtener("lote_nomina", request.path_params["id"])
    if not lote:
        return render(request, "empresa/no_encontrado.html", status=404)
    errores = json.loads(lote["errores_json"])
    recibos = t.filas(
        """SELECT r.*, tr.nombres, tr.cedula FROM recibo r JOIN trabajador tr ON tr.id = r.trabajador_id
           WHERE r.empresa_id = :empresa_id AND r.lote_id = :lid ORDER BY tr.nombres""", {"lid": lote["id"]})
    filas = json.loads(lote["filas_json"]) if not recibos else []
    resumen = {"trabajadores": len({f["cedula"] for f in filas}) if filas else len(recibos)}
    tot = {"asig_ves": Decimal(0), "deduc_ves": Decimal(0), "asig_usd": Decimal(0), "deduc_usd": Decimal(0)}
    for r in recibos:
        for k in tot:
            tot[k] += Decimal(r[f"total_{k}"])
    for f in filas:
        k = ("asig_" if f["tipo"] == "asignacion" else "deduc_") + f["moneda"].lower()
        tot[k] += Decimal(f["monto"])
    creador = db.fila("SELECT nombre FROM usuario WHERE id = ?", (lote["creado_por"],))
    firmante = db.fila("SELECT nombre FROM usuario WHERE id = ?", (lote["firmado_por"],)) if lote["firmado_por"] else None
    return render(request, "empresa/lote.html", {
        "lote": lote, "errores": [e for e in errores if not e.get("advertencia")],
        "advertencias": [e for e in errores if e.get("advertencia")], "recibos": recibos, "tot": tot,
        "resumen": resumen, "creador": creador, "firmante": firmante,
        "demo_otp": request.session.pop("demo_otp_firma", None), "tipos": nomina.TIPOS_LOTE,
        "es_firmante": "firmante" in request.state.usuario["lista_roles"],
    })


@requiere("admin", "analista")
async def lote_generar(request: Request):
    form = await formulario(request)
    if form is None:
        return prohibido()
    lid = request.path_params["id"]
    try:
        n = rec.generar_recibos(request.state.tenant.empresa_id, lid, ip(request))
        auditar(request.state.tenant.empresa_id, "recibos_generados", request.state.usuario["id"], lid, {"n": n}, ip(request))
        flash(request, f"Se generaron {n} recibos en borrador. Revísalos y envíalos a firma.")
    except rec.ErrorTransicion as e:
        flash(request, str(e), "error")
    return redirigir(f"/app/lotes/{lid}")


@requiere("firmante")
async def lote_solicitar_firma(request: Request):
    form = await formulario(request)
    if form is None:
        return prohibido()
    lid = request.path_params["id"]
    u = request.state.usuario
    lote = request.state.tenant.obtener("lote_nomina", lid)
    if not lote or lote["estado"] != "generado":
        flash(request, "Este lote no está listo para firmar", "error")
        return redirigir(f"/app/lotes/{lid}")
    codigo = crear_otp("firma_lote", f"{u['id']}:{lid}")
    notificaciones.enviar("correo", u["correo"], "Código para firmar el lote",
                          f"Código para firmar el lote N.º {lote['numero']}: {codigo}. Vence en 5 minutos.", u["empresa_id"])
    if config.DEMO:
        request.session["demo_otp_firma"] = codigo
    flash(request, f"Te enviamos un código a {notificaciones.ocultar(u['correo'])} para confirmar la firma.")
    return redirigir(f"/app/lotes/{lid}?firmar=1")


@requiere("firmante")
async def lote_firmar(request: Request):
    form = await formulario(request)
    if form is None:
        return prohibido()
    lid = request.path_params["id"]
    u = request.state.usuario
    ok, msg = verificar_otp("firma_lote", f"{u['id']}:{lid}", form.get("codigo") or "")
    if not ok:
        flash(request, msg, "error")
        return redirigir(f"/app/lotes/{lid}?firmar=1")
    try:
        n = rec.firmar_lote(u["empresa_id"], lid, u, ip(request))
        auditar(u["empresa_id"], "lote_firmado", u["id"], lid, {"recibos": n}, ip(request))
        flash(request, f"Lote firmado: {n} recibos con firma electrónica y sello de tiempo.")
    except rec.ErrorTransicion as e:
        flash(request, str(e), "error")
    return redirigir(f"/app/lotes/{lid}")


@requiere("admin", "analista", "firmante")
async def lote_notificar(request: Request):
    form = await formulario(request)
    if form is None:
        return prohibido()
    lid = request.path_params["id"]
    try:
        r = rec.notificar_lote(request.state.tenant.empresa_id, lid, ip(request))
        auditar(request.state.tenant.empresa_id, "lote_notificado", request.state.usuario["id"], lid, r, ip(request))
        flash(request, f"Se notificó a {r['enviados']} trabajador(es).")
        if r["sin_contacto"]:
            flash(request, f"{r['sin_contacto']} trabajador(es) no tienen correo ni WhatsApp.", "error")
    except rec.ErrorTransicion as e:
        flash(request, str(e), "error")
    return redirigir(f"/app/lotes/{lid}")


@requiere("firmante")
async def bandeja_firma(request: Request):
    t = request.state.tenant
    pendientes = t.filas(
        """SELECT l.*, (SELECT COUNT(*) FROM recibo r WHERE r.lote_id = l.id) AS recibos
           FROM lote_nomina l WHERE l.empresa_id = :empresa_id AND l.estado = 'generado' ORDER BY l.numero""")
    cert = None
    if hasattr(proveedor(), "certificado_info"):
        cert = proveedor().certificado_info(request.state.empresa, request.state.usuario["nombre"])
    return render(request, "empresa/firma.html", {"pendientes": pendientes, "cert": cert,
                                                   "proveedor": proveedor().nombre})


# ------------------------------------------------------------------ recibos
def _recibo_empresa(request: Request):
    return request.state.tenant.fila(
        """SELECT r.*, tr.nombres, tr.cedula, tr.cargo, tr.correo, tr.whatsapp, l.numero AS lote_numero,
                  l.periodo_desde, l.periodo_hasta, l.tipo, l.tasa_bcv
           FROM recibo r JOIN trabajador tr ON tr.id = r.trabajador_id JOIN lote_nomina l ON l.id = r.lote_id
           WHERE r.id = :id AND r.empresa_id = :empresa_id""", {"id": request.path_params["id"]})


@requiere()
async def recibo_detalle(request: Request):
    r = _recibo_empresa(request)
    if not r:
        return render(request, "empresa/no_encontrado.html", status=404)
    t = request.state.tenant
    evidencias = t.filas("SELECT * FROM evidencia WHERE empresa_id = :empresa_id AND recibo_id = :rid ORDER BY rowid",
                         {"rid": r["id"]})
    cadena_ok = verificar_cadena(evidencias)
    for e in evidencias:
        e["detalle_dict"] = json.loads(e["detalle"])
    lineas = t.filas("SELECT * FROM recibo_linea WHERE empresa_id = :empresa_id AND recibo_id = :rid ORDER BY orden",
                     {"rid": r["id"]})
    return render(request, "empresa/recibo.html", {
        "r": r, "evidencias": evidencias, "lineas": lineas, "cadena_ok": cadena_ok,
        "puede_anular": bool({"admin", "firmante"} & set(request.state.usuario["lista_roles"])) and r["estado"] != "anulado"
                        and r["estado"] != "borrador",
        "reemplazo": db.fila("SELECT id, codigo_verif FROM recibo WHERE reemplaza_a = ?", (r["id"],)),
    })


@requiere()
async def recibo_pdf(request: Request):
    r = _recibo_empresa(request)
    ruta = rec.ruta_pdf(r) if r else None
    if not ruta or not ruta.exists():
        return render(request, "empresa/no_encontrado.html", status=404)
    return FileResponse(ruta, media_type="application/pdf", filename=f"recibo-{r['codigo_verif']}.pdf",
                        content_disposition_type="inline")


@requiere("admin", "firmante")
async def recibo_anular(request: Request):
    form = await formulario(request)
    if form is None:
        return prohibido()
    rid = request.path_params["id"]
    try:
        rec.anular(request.state.tenant.empresa_id, rid, form.get("motivo") or "", request.state.usuario, ip(request))
        auditar(request.state.tenant.empresa_id, "recibo_anulado", request.state.usuario["id"], rid,
                {"motivo": form.get("motivo")}, ip(request))
        flash(request, "Recibo anulado. Para reemplazarlo, carga un lote del mismo período y tipo con los datos corregidos.")
    except rec.ErrorTransicion as e:
        flash(request, str(e), "error")
    return redirigir(f"/app/recibos/{rid}")


@requiere()
async def recibo_evidencias(request: Request):
    r = _recibo_empresa(request)
    if not r:
        return JSONResponse({"error": "no encontrado"}, status_code=404)
    t = request.state.tenant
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
        "generado_en": db.ahora(),
    }
    return JSONResponse(datos, headers={"Content-Disposition": f"attachment; filename=evidencias-{r['codigo_verif']}.json"})


# ------------------------------------------------------------------ usuarios
@requiere("admin")
async def usuarios(request: Request):
    t = request.state.tenant
    if request.method == "POST":
        form = await formulario(request)
        if form is None:
            return prohibido()
        correo = (form.get("correo") or "").strip().lower()
        roles = [r for r in form.getlist("roles") if r in ROLES]
        nombre = (form.get("nombre") or "").strip()
        if "@" not in correo or not nombre or not roles:
            flash(request, "Completa nombre, correo y al menos un rol", "error")
        elif db.fila("SELECT 1 FROM usuario WHERE correo = ?", (correo,)):
            flash(request, "Ese correo ya tiene una cuenta", "error")
        else:
            import secrets as _s
            temporal = _s.token_urlsafe(9) + "7a"
            with db.tx() as con:
                db.insertar(con, "usuario", {"id": db.nuevo_id(), "empresa_id": t.empresa_id, "nombre": nombre,
                                             "correo": correo, "pass_hash": hash_password(temporal),
                                             "roles": ",".join(roles), "activo": 1, "intentos_fallidos": 0,
                                             "creado_en": db.ahora()})
            notificaciones.enviar("correo", correo, "Te invitaron a la plataforma de recibos",
                                  f"{request.state.usuario['nombre']} te dio acceso. Tu contraseña temporal es {temporal}",
                                  t.empresa_id)
            auditar(t.empresa_id, "usuario_invitado", request.state.usuario["id"], correo, {"roles": roles}, ip(request))
            flash(request, f"Invitación enviada a {correo}" + (f" (demo: contraseña temporal {temporal})" if config.DEMO else ""))
        return redirigir("/app/usuarios")
    lista = t.filas("SELECT * FROM usuario WHERE empresa_id = :empresa_id ORDER BY nombre")
    return render(request, "empresa/usuarios.html", {"lista": lista, "roles": ROLES})


# ------------------------------------------------------------------ reportes y facturación
@requiere("admin", "analista")
async def reportes(request: Request):
    t = request.state.tenant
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
    return render(request, "empresa/reportes.html", {"por_lote": por_lote, "observados": observados})


@requiere("admin")
async def facturacion_vista(request: Request):
    empresa = request.state.empresa
    mes = request.query_params.get("mes") or _mes_actual()
    if len(mes) != 7:
        mes = _mes_actual()
    n = facturacion.trabajadores_procesados(empresa["id"], mes)
    cuota = facturacion.calcular_cuota(n, empresa["plan"])
    historial = []
    for r in db.filas("""SELECT DISTINCT substr(firmado_en, 1, 7) AS mes FROM recibo
                         WHERE empresa_id = ? AND firmado_en IS NOT NULL ORDER BY mes DESC LIMIT 12""", (empresa["id"],)):
        nn = facturacion.trabajadores_procesados(empresa["id"], r["mes"])
        historial.append({"mes": r["mes"], "n": nn, "cuota": facturacion.calcular_cuota(nn, empresa["plan"])})
    return render(request, "empresa/facturacion.html", {
        "mes": mes, "cuota": cuota, "planes": facturacion.PLANES, "historial": historial,
        "plan_contratado": facturacion.PLAN_POR_CLAVE[empresa["plan"]]})


async def plantilla_nomina(request: Request):
    return Response(nomina.plantilla_nomina(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": "attachment; filename=plantilla-nomina.xlsx"})


async def plantilla_trabajadores(request: Request):
    return Response(nomina.plantilla_trabajadores(),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": "attachment; filename=plantilla-trabajadores.xlsx"})


rutas = [
    Route("/registro", registro, methods=["GET", "POST"]),
    Route("/login", login, methods=["GET", "POST"]),
    Route("/login/codigo", login_codigo, methods=["GET", "POST"]),
    Route("/salir", salir),
    Route("/app", tablero),
    Route("/app/trabajadores", trabajadores, methods=["GET", "POST"]),
    Route("/app/trabajadores/importar", importar_trabajadores, methods=["POST"]),
    Route("/app/trabajadores/{id}", trabajador_detalle),
    Route("/app/nomina/nueva", nomina_nueva, methods=["GET", "POST"]),
    Route("/app/lotes", lotes),
    Route("/app/lotes/{id}", lote_detalle),
    Route("/app/lotes/{id}/generar", lote_generar, methods=["POST"]),
    Route("/app/lotes/{id}/solicitar-firma", lote_solicitar_firma, methods=["POST"]),
    Route("/app/lotes/{id}/firmar", lote_firmar, methods=["POST"]),
    Route("/app/lotes/{id}/notificar", lote_notificar, methods=["POST"]),
    Route("/app/firma", bandeja_firma),
    Route("/app/recibos/{id}", recibo_detalle),
    Route("/app/recibos/{id}/pdf", recibo_pdf),
    Route("/app/recibos/{id}/anular", recibo_anular, methods=["POST"]),
    Route("/app/recibos/{id}/evidencias.json", recibo_evidencias),
    Route("/app/usuarios", usuarios, methods=["GET", "POST"]),
    Route("/app/reportes", reportes),
    Route("/app/facturacion", facturacion_vista),
    Route("/plantillas/nomina.xlsx", plantilla_nomina),
    Route("/plantillas/trabajadores.xlsx", plantilla_trabajadores),
]
