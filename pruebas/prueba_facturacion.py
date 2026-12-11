from decimal import Decimal

import pytest

from app.servicios.facturacion import calcular_cuota


@pytest.mark.parametrize("n, monto, plan", [
    (0, "60.00", "inicio"),        # cuota mínima
    (15, "60.00", "inicio"),       # 15 x 3 = 45 < mínimo 60
    (30, "90.00", "inicio"),
    (45, "130.00", "inicio"),      # 135 → tope anti-salto: mínima de Pyme
    (120, "300.00", "pyme"),
    (350, "700.00", "empresa"),
    (800, "1200.00", "corporativo"),  # 1.280 → tope anti-salto: mínima de Grande
    (3000, "3600.00", "grande"),
    (10000, "9000.00", "enterprise"),
])
def prueba_tabla_del_plan_de_negocio(n, monto, plan):
    c = calcular_cuota(n)
    assert c.monto == Decimal(monto)
    assert c.plan.clave == plan


def prueba_nunca_se_paga_mas_por_tener_menos_trabajadores():
    anterior = Decimal(0)
    for n in range(1, 6001):
        m = calcular_cuota(n).monto
        assert m >= anterior, f"La cuota bajó al pasar a {n} trabajadores"
        anterior = m


def prueba_plan_contratado_superior_aplica_su_minimo():
    assert calcular_cuota(30, "pyme").monto == Decimal("130.00")
