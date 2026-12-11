"""Portal del trabajador (móvil primero): acceso con cédula + OTP, ver, descargar y confirmar recibos."""
from __future__ import annotations

from starlette.requests import Request
from starlette.responses import FileResponse
from starlette.routing import Route

from .. import config, db
from ..security import crear_otp, verificar_otp
from ..services import nomina, notificaciones
from ..services import recibos as rec
from ..web import flash, formulario, ip, prohibido, redirigir, render, requiere_trabajador, ua


async def acceso(request: Request):
    if request.method == "GET":
        if request.query_params.get("c"):
            request.session["t_codigo_recibo"] = request.query_params["c"]
        return render(request, "trabajador/acceso.html")
    form = await formulario(request)
    if form is None:
        return prohibido()
    cedula = nomina.normalizar_cedula(form.get("cedula"))
    trabs = db.filas("SELECT * FROM trabajador WHERE cedula = ?", (cedula,)) if cedula else []
    contactos = {c for t in trabs for c in (t["whatsapp"], t["correo"]) if c}
    # Misma respuesta exista o no la cédula, para no revelar quién trabaja dónde.
    if cedula and contactos:
        codigo = crear_otp("trabajador_acceso", cedula)
        enviados = set()
        for t in trabs:
            for canal, destino in (("whatsapp", t["whatsapp"]), ("correo", t["correo"])):
                if destino and destino not in enviados:
                    notificaciones.enviar(canal, destino, "Código de acceso a tus recibos",
                                          f"Tu código para ver tus recibos de pago es {codigo}. Vence en 5 minutos.",
                                          t["empresa_id"])
                    enviados.add(destino)
        request.session["t_destinos"] = [notificaciones.ocultar(d) for d in enviados]
        if config.DEMO:
            request.session["t_demo_otp"] = codigo
    request.session["t_pendiente"] = cedula or (form.get("cedula") or "")[:20]
    return redirigir("/t/codigo")


async def codigo(request: Request):
    cedula = request.session.get("t_pendiente")
    if not cedula:
        return redirigir("/t/acceso")
    if request.method == "GET":
        return render(request, "trabajador/codigo.html", {
            "destinos": request.session.get("t_destinos", []), "demo_otp": request.session.get("t_demo_otp")})
    form = await formulario(request)
    if form is None:
        return prohibido()
    ok, msg = verificar_otp("trabajador_acceso", cedula, form.get("codigo") or "")
    if not ok:
        flash(request, msg, "error")
        return redirigir("/t/codigo")
    codigo_recibo = request.session.get("t_codigo_recibo")
    for k in ("t_pendiente", "t_destinos", "t_demo_otp", "t_codigo_recibo"):
        request.session.pop(k, None)
    request.session["t_cedula"] = cedula
    if codigo_recibo:
        r = db.fila("""SELECT r.id FROM recibo r JOIN trabajador t ON t.id = r.trabajador_id
                       WHERE r.codigo_verif = ? AND t.cedula = ?""", (codigo_recibo, cedula))
        if r:
            return redirigir(f"/t/recibos/{r['id']}")
    return redirigir("/t/recibos")


def _mis_recibos(cedula: str, recibo_id: str | None = None):
    sql = """SELECT r.*, e.razon_social, e.rif, l.periodo_desde, l.periodo_hasta, l.tipo, l.tasa_bcv
             FROM recibo r JOIN trabajador t ON t.id = r.trabajador_id JOIN empresa e ON e.id = r.empresa_id
             JOIN lote_nomina l ON l.id = r.lote_id
             WHERE t.cedula = ? AND r.estado NOT IN ('borrador', 'firmado')"""
    if recibo_id:
        return db.fila(sql + " AND r.id = ?", (cedula, recibo_id))
    return db.filas(sql + " ORDER BY l.periodo_hasta DESC, r.creado_en DESC", (cedula,))


@requiere_trabajador
async def mis_recibos(request: Request):
    lista = _mis_recibos(request.state.cedula)
    nombre = request.state.trabajadores[0]["nombres"] if request.state.trabajadores else ""
    return render(request, "trabajador/recibos.html", {"lista": lista, "nombre": nombre,
                                                       "pendientes": sum(1 for r in lista if r["estado"] in ("notificado", "entregado"))})


@requiere_trabajador
async def ver_recibo(request: Request):
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    if not r:
        return render(request, "trabajador/no_encontrado.html", status=404)
    rec.marcar_abierto(r["id"], ip(request), ua(request))
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    lineas = db.filas("SELECT * FROM recibo_linea WHERE recibo_id = ? ORDER BY tipo, orden", (r["id"],))
    return render(request, "trabajador/recibo.html", {
        "r": r, "lineas": lineas, "pidio_codigo": request.query_params.get("confirmar") == "1",
        "demo_otp": request.session.pop("t_demo_otp_conf", None),
        "destinos": request.session.get("t_destinos_conf", []),
        "reemplazo": db.fila("SELECT id FROM recibo WHERE reemplaza_a = ?", (r["id"],))})


@requiere_trabajador
async def pdf_recibo(request: Request):
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    ruta = rec.ruta_pdf(r) if r else None
    if not ruta or not ruta.exists():
        return render(request, "trabajador/no_encontrado.html", status=404)
    with db.tx() as con:
        from ..security import registrar_evidencia
        registrar_evidencia(con, r["empresa_id"], r["id"], "descargado", {}, ip(request), ua(request))
    return FileResponse(ruta, media_type="application/pdf", filename=f"recibo-{r['codigo_verif']}.pdf")


@requiere_trabajador
async def solicitar_confirmacion(request: Request):
    form = await formulario(request)
    if form is None:
        return prohibido()
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    if not r or r["estado"] not in ("notificado", "entregado"):
        flash(request, "Este recibo no se puede confirmar", "error")
        return redirigir("/t/recibos")
    trab = db.fila("SELECT * FROM trabajador WHERE id = ?", (r["trabajador_id"],))
    codigo = crear_otp("confirmar_recibo", r["id"])
    canales = notificaciones.enviar_a_trabajador(trab, "Código para confirmar tu recibo",
                                                 f"Tu código para confirmar la recepción del recibo {r['codigo_verif']} es {codigo}.")
    with db.tx() as con:
        from ..security import registrar_evidencia
        registrar_evidencia(con, r["empresa_id"], r["id"], "otp_enviado", {"canales": canales}, ip(request), ua(request))
    request.session["t_destinos_conf"] = [notificaciones.ocultar(d) for d in (trab["whatsapp"], trab["correo"]) if d]
    if config.DEMO:
        request.session["t_demo_otp_conf"] = codigo
    request.session["t_observacion"] = (form.get("observacion") or "")[:500]
    return redirigir(f"/t/recibos/{r['id']}?confirmar=1")


@requiere_trabajador
async def confirmar(request: Request):
    form = await formulario(request)
    if form is None:
        return prohibido()
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    if not r:
        return render(request, "trabajador/no_encontrado.html", status=404)
    ok, msg = verificar_otp("confirmar_recibo", r["id"], form.get("codigo") or "")
    if not ok:
        flash(request, msg, "error")
        return redirigir(f"/t/recibos/{r['id']}?confirmar=1")
    obs = form.get("observacion") or request.session.pop("t_observacion", "")
    try:
        rec.confirmar(r["id"], obs, ip(request), ua(request))
        flash(request, "Listo. Confirmaste que recibiste tu recibo de pago.")
    except rec.ErrorTransicion as e:
        flash(request, str(e), "error")
    return redirigir(f"/t/recibos/{r['id']}")


async def salir(request: Request):
    for k in list(request.session.keys()):
        if k.startswith("t_"):
            request.session.pop(k)
    return redirigir("/t/acceso")


rutas = [
    Route("/t/acceso", acceso, methods=["GET", "POST"]),
    Route("/t/codigo", codigo, methods=["GET", "POST"]),
    Route("/t/recibos", mis_recibos),
    Route("/t/recibos/{id}", ver_recibo),
    Route("/t/recibos/{id}/pdf", pdf_recibo),
    Route("/t/recibos/{id}/solicitar-confirmacion", solicitar_confirmacion, methods=["POST"]),
    Route("/t/recibos/{id}/confirmar", confirmar, methods=["POST"]),
    Route("/t/salir", salir),
]
