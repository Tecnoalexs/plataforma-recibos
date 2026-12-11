"""Portal del trabajador (móvil primero): acceso con cédula + OTP, ver, descargar y confirmar recibos."""
from __future__ import annotations

from starlette.requests import Request
from starlette.responses import FileResponse
from starlette.routing import Route

from .. import bd, configuracion
from ..seguridad import crear_codigo_otp, verificar_codigo_otp
from ..servicios import nomina, notificaciones
from ..servicios import recibos as rec
from ..comun import avisar, formulario, ip_cliente, prohibido, redirigir, mostrar, requiere_trabajador, navegador


async def acceso(request: Request):
    """Pantalla /t/acceso: el trabajador escribe su cédula y recibe un código por WhatsApp o correo."""
    if request.method == "GET":
        if request.query_params.get("c"):
            request.session["t_codigo_recibo"] = request.query_params["c"]
        return mostrar(request, "trabajador/acceso.html")
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    cedula = nomina.normalizar_cedula(datos.get("cedula"))
    trabs = bd.filas("SELECT * FROM trabajador WHERE cedula = ?", (cedula,)) if cedula else []
    contactos = {c for t in trabs for c in (t["whatsapp"], t["correo"]) if c}
    # Misma respuesta exista o no la cédula, para no revelar quién trabaja dónde.
    if cedula and contactos:
        codigo = crear_codigo_otp("trabajador_acceso", cedula)
        enviados = set()
        for t in trabs:
            for canal, destino in (("whatsapp", t["whatsapp"]), ("correo", t["correo"])):
                if destino and destino not in enviados:
                    notificaciones.enviar(canal, destino, "Código de acceso a tus recibos",
                                          f"Tu código para ver tus recibos de pago es {codigo}. Vence en 5 minutos.",
                                          t["empresa_id"])
                    enviados.add(destino)
        request.session["t_destinos"] = [notificaciones.ocultar(d) for d in enviados]
        if configuracion.MODO_DEMO:
            request.session["t_demo_otp"] = codigo
    request.session["t_pendiente"] = cedula or (datos.get("cedula") or "")[:20]
    return redirigir("/t/codigo")


async def codigo(request: Request):
    """Pantalla /t/codigo: valida el código y abre la sesión del trabajador."""
    cedula = request.session.get("t_pendiente")
    if not cedula:
        return redirigir("/t/acceso")
    if request.method == "GET":
        return mostrar(request, "trabajador/codigo.html", {
            "destinos": request.session.get("t_destinos", []), "demo_otp": request.session.get("t_demo_otp")})
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    ok, mensaje = verificar_codigo_otp("trabajador_acceso", cedula, datos.get("codigo") or "")
    if not ok:
        avisar(request, mensaje, "error")
        return redirigir("/t/codigo")
    codigo_recibo = request.session.get("t_codigo_recibo")
    for k in ("t_pendiente", "t_destinos", "t_demo_otp", "t_codigo_recibo"):
        request.session.pop(k, None)
    request.session["t_cedula"] = cedula
    if codigo_recibo:
        r = bd.fila("""SELECT r.id FROM recibo r JOIN trabajador t ON t.id = r.trabajador_id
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
        return bd.fila(sql + " AND r.id = ?", (cedula, recibo_id))
    return bd.filas(sql + " ORDER BY l.periodo_hasta DESC, r.creado_en DESC", (cedula,))


@requiere_trabajador
async def mis_recibos(request: Request):
    """Lista de recibos del trabajador, del más reciente al más antiguo."""
    lista = _mis_recibos(request.state.cedula)
    nombre = request.state.trabajadores[0]["nombres"] if request.state.trabajadores else ""
    return mostrar(request, "trabajador/recibos.html", {"lista": lista, "nombre": nombre,
                                                       "pendientes": sum(1 for r in lista if r["estado"] in ("notificado", "entregado"))})


@requiere_trabajador
async def ver_recibo(request: Request):
    """Detalle de un recibo. Al abrirlo queda registrado como entregado."""
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    if not r:
        return mostrar(request, "trabajador/no_encontrado.html", status=404)
    rec.marcar_abierto(r["id"], ip_cliente(request), navegador(request))
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    lineas = bd.filas("SELECT * FROM recibo_linea WHERE recibo_id = ? ORDER BY tipo, orden", (r["id"],))
    return mostrar(request, "trabajador/recibo.html", {
        "r": r, "lineas": lineas, "pidio_codigo": request.query_params.get("confirmar") == "1",
        "demo_otp": request.session.pop("t_demo_otp_conf", None),
        "destinos": request.session.get("t_destinos_conf", []),
        "reemplazo": bd.fila("SELECT id FROM recibo WHERE reemplaza_a = ?", (r["id"],))})


@requiere_trabajador
async def pdf_recibo(request: Request):
    """Descarga del PDF firmado; queda registrado en las evidencias."""
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    ruta = rec.ruta_pdf(r) if r else None
    if not ruta or not ruta.exists():
        return mostrar(request, "trabajador/no_encontrado.html", status=404)
    with bd.transaccion() as con:
        from ..seguridad import registrar_evidencia
        registrar_evidencia(con, r["empresa_id"], r["id"], "descargado", {}, ip_cliente(request), navegador(request))
    return FileResponse(ruta, media_type="application/pdf", filename=f"recibo-{r['codigo_verif']}.pdf")


@requiere_trabajador
async def solicitar_confirmacion(request: Request):
    """Envía al trabajador un código para confirmar que recibió el recibo."""
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    if not r or r["estado"] not in ("notificado", "entregado"):
        avisar(request, "Este recibo no se puede confirmar", "error")
        return redirigir("/t/recibos")
    trab = bd.fila("SELECT * FROM trabajador WHERE id = ?", (r["trabajador_id"],))
    codigo = crear_codigo_otp("confirmar_recibo", r["id"])
    canales = notificaciones.enviar_a_trabajador(trab, "Código para confirmar tu recibo",
                                                 f"Tu código para confirmar la recepción del recibo {r['codigo_verif']} es {codigo}.")
    with bd.transaccion() as con:
        from ..seguridad import registrar_evidencia
        registrar_evidencia(con, r["empresa_id"], r["id"], "otp_enviado", {"canales": canales}, ip_cliente(request), navegador(request))
    request.session["t_destinos_conf"] = [notificaciones.ocultar(d) for d in (trab["whatsapp"], trab["correo"]) if d]
    if configuracion.MODO_DEMO:
        request.session["t_demo_otp_conf"] = codigo
    request.session["t_observacion"] = (datos.get("observacion") or "")[:500]
    return redirigir(f"/t/recibos/{r['id']}?confirmar=1")


@requiere_trabajador
async def confirmar(request: Request):
    """Verifica el código y marca el recibo como confirmado, con la observación si la hay."""
    datos = await formulario(request)
    if datos is None:
        return prohibido()
    r = _mis_recibos(request.state.cedula, request.path_params["id"])
    if not r:
        return mostrar(request, "trabajador/no_encontrado.html", status=404)
    ok, mensaje = verificar_codigo_otp("confirmar_recibo", r["id"], datos.get("codigo") or "")
    if not ok:
        avisar(request, mensaje, "error")
        return redirigir(f"/t/recibos/{r['id']}?confirmar=1")
    obs = datos.get("observacion") or request.session.pop("t_observacion", "")
    try:
        rec.confirmar(r["id"], obs, ip_cliente(request), navegador(request))
        avisar(request, "Listo. Confirmaste que recibiste tu recibo de pago.")
    except rec.ErrorTransicion as e:
        avisar(request, str(e), "error")
    return redirigir(f"/t/recibos/{r['id']}")


async def salir(request: Request):
    """Cierra la sesión y vuelve a la pantalla de acceso."""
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
