"""Planes de línea base y cálculo de la cuota mensual por trabajador procesado."""
from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

from .. import db


@dataclass(frozen=True)
class Plan:
    clave: str
    nombre: str
    desde: int
    hasta: int | None
    tarifa: Decimal      # S/ por trabajador al mes
    minimo: Decimal      # cuota mínima mensual S/


PLANES: tuple[Plan, ...] = (
    Plan("inicio", "Inicio", 1, 50, Decimal("3.00"), Decimal("60")),
    Plan("pyme", "Pyme", 51, 200, Decimal("2.50"), Decimal("130")),
    Plan("empresa", "Empresa", 201, 500, Decimal("2.00"), Decimal("400")),
    Plan("corporativo", "Corporativo", 501, 1000, Decimal("1.60"), Decimal("800")),
    Plan("grande", "Grande", 1001, 5000, Decimal("1.20"), Decimal("1200")),
    Plan("enterprise", "Enterprise", 5001, None, Decimal("0.90"), Decimal("4500")),
)

PLAN_POR_CLAVE = {p.clave: p for p in PLANES}


def plan_para(trabajadores: int) -> Plan:
    for p in PLANES:
        if trabajadores <= (p.hasta or 10**12):
            return p
    return PLANES[-1]


def _costo(plan: Plan, n: int) -> Decimal:
    return max(plan.minimo, plan.tarifa * n)


@dataclass
class Cuota:
    trabajadores: int
    plan: Plan
    monto: Decimal
    detalle: str
    anti_salto: bool

    @property
    def precio_efectivo(self) -> Decimal:
        if self.trabajadores == 0:
            return Decimal("0")
        return (self.monto / self.trabajadores).quantize(Decimal("0.01"), ROUND_HALF_UP)


def calcular_cuota(trabajadores: int, plan_contratado: str | None = None) -> Cuota:
    """Cuota = mayor entre la mínima del plan y trabajadores x tarifa.

    Regla anti-salto: si la cuota de un plan superior resulta menor, se cobra esa.
    Así ningún cliente paga más por tener menos trabajadores.
    """
    n = max(0, int(trabajadores))
    plan = plan_para(max(n, 1))
    # La línea base contratada nunca baja el plan por debajo de lo contratado.
    if plan_contratado and plan_contratado in PLAN_POR_CLAVE:
        contratado = PLAN_POR_CLAVE[plan_contratado]
        if PLANES.index(contratado) > PLANES.index(plan):
            plan = contratado
    idx = PLANES.index(plan)
    monto = _costo(plan, n)
    detalle = f"{n} x S/ {plan.tarifa} = S/ {plan.tarifa * n:.2f}"
    if plan.tarifa * n < plan.minimo:
        detalle = f"Cuota mínima del plan {plan.nombre}: S/ {plan.minimo:.2f}"
    anti = False
    for superior in PLANES[idx + 1:]:
        c = _costo(superior, n)
        if c < monto:
            monto, anti = c, True
            detalle = f"{n} x S/ {plan.tarifa} = S/ {plan.tarifa * n:.2f} → tope anti-salto (mínima del plan {superior.nombre})"
    return Cuota(n, plan, monto.quantize(Decimal("0.01"), ROUND_HALF_UP), detalle, anti)


def trabajadores_procesados(empresa_id: str, mes: str) -> int:
    """Trabajadores distintos con al menos un recibo firmado en el mes (AAAA-MM)."""
    r = db.fila(
        """SELECT COUNT(DISTINCT trabajador_id) AS n FROM recibo
           WHERE empresa_id = ? AND firmado_en IS NOT NULL AND substr(firmado_en, 1, 7) = ?""",
        (empresa_id, mes),
    )
    return int(r["n"]) if r else 0
