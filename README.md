# ReciboVE — Plataforma de recibos de pago con firma electrónica (Venezuela)

Portal web para que las empresas venezolanas generen, firmen electrónicamente, entreguen y archiven los recibos de pago de sus trabajadores (art. 106 de la LOTTT), y para que cada trabajador los consulte y confirme desde el teléfono.

> **Estado: prototipo funcional (v0.1).** El flujo completo funciona de punta a punta. La firma usa un **proveedor simulado sin validez legal** y los mensajes de WhatsApp y correo se guardan en una bandeja de demostración. Ver [Qué falta para producción](#qué-falta-para-producción).

`ReciboVE` es un nombre provisional.

## El código está en español

Carpetas, archivos, funciones, variables, columnas de la base de datos, pruebas y comentarios están en español. Lo único en inglés son las palabras propias de Python (`def`, `class`, `return`, `import`…), de SQL (`SELECT`, `WHERE`…) y los nombres de las bibliotecas que se usan (Starlette, Jinja2, openpyxl, reportlab). La [guía del código](documentacion/GUIA_DEL_CODIGO.md) explica cada parte y trae un glosario de esos términos.

## Portal definitivo (Python + PostgreSQL), módulo por módulo

Además del prototipo, el portal definitivo se está construyendo en `portal/`, un módulo a la vez, sobre PostgreSQL con seguridad por empresa en la propia base de datos (Row-Level Security).

| Módulo | Estado | Documentación |
| --- | --- | --- |
| 1. Acceso: usuarios, Argon2id, dos pasos (autenticador o correo), ingreso por documento, sesiones, roles y permisos, operador de plataforma, API | Listo, con 66 pruebas | [MODULO_ACCESO.md](documentacion/MODULO_ACCESO.md) · [SEGURIDAD_AUTENTICACION.md](documentacion/SEGURIDAD_AUTENTICACION.md) |
| 2. Trabajadores | Pendiente | |
| 3. Nómina y recibos | Pendiente | |
| 4. Firma con el PSC | Pendiente | |

Arranque rápido del portal:

```bash
docker compose up -d                      # PostgreSQL 16
pip install -r requirements.txt
cp .env.ejemplo .env                      # y cambia las claves
python -m portal.herramientas.migrar
python -m portal.herramientas.demo
uvicorn portal.principal:aplicacion --reload
```

## Prototipo (v0.1, SQLite): qué hace

| Portal | Funciones |
| --- | --- |
| Empresa | Registro con RIF y plan · inicio de sesión con contraseña + código OTP · usuarios y roles (administrador, analista, firmante) · trabajadores (manual o Excel) · carga de nómina en Excel/CSV con validación fila por fila · recibos en Bs y US$ con tasa BCV · firma por lote con OTP del firmante · notificación por WhatsApp y correo · expediente de evidencias encadenado por hash · anulación y reemplazo · reporte de cumplimiento · consumo mensual con plan de línea base y regla anti-salto |
| Trabajador (móvil) | Acceso con cédula + OTP, sin contraseña · lista de recibos · detalle y PDF firmado · confirmación de recepción con OTP y observación opcional |
| Público | Verificación del recibo por código QR (firma, sello de tiempo y estado, sin montos) |

## Probarlo en 3 minutos

Requiere Python 3.12 o superior.

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m herramientas.demo --completo   # empresa ficticia, 25 trabajadores y un lote firmado
uvicorn app.principal:aplicacion --reload
```

Abre <http://localhost:8000>.

| Usuario | Correo | Contraseña | Roles |
| --- | --- | --- | --- |
| Administradora | `admin@demo.ve` | `Demo2026segura` | administrador, analista |
| Analista | `nomina@demo.ve` | `Demo2026segura` | analista |
| Firmante | `firma@demo.ve` | `Demo2026segura` | firmante, administrador |

En modo demostración (`ENTORNO=desarrollo`) los códigos OTP aparecen en pantalla y todos los mensajes se ven en <http://localhost:8000/demo/bandeja>. Para probar el portal del trabajador, entra en `/t/acceso` con una cédula de la lista de trabajadores. El archivo `datos/ejemplos/nomina-demo.xlsx` sirve para cargar un lote nuevo.

## Flujo de un lote

1. **Cargar:** el analista sube el Excel (una fila por trabajador y concepto). Si hay errores, se listan por fila y no se genera nada.
2. **Generar:** se crea un recibo en borrador por trabajador (PDF con marca de agua).
3. **Firmar:** el firmante pide un código, lo escribe y el lote completo se firma; cada PDF queda con hash SHA-256, firma y sello de tiempo, y ya no se puede modificar.
4. **Notificar:** cada trabajador recibe un enlace por WhatsApp y/o correo.
5. **Confirmar:** el trabajador entra con su cédula + OTP, revisa y confirma; puede dejar una observación. Confirmar no implica aceptar el contenido.

Un recibo firmado nunca se edita: se **anula** con motivo y el siguiente lote del mismo período y tipo lo **reemplaza** automáticamente (queda enlazado en ambos sentidos).

## Estructura

```
app/
  principal.py          # punto de entrada: crea la aplicación, la sesión y las cabeceras de seguridad
  configuracion.py      # valores leídos de variables de entorno
  bd.py                 # base de datos; FiltroEmpresa obliga a filtrar por empresa_id
  esquema.sql           # tablas (SQLite en el prototipo)
  seguridad.py          # contraseñas (scrypt), códigos OTP, CSRF, bitácoras encadenadas por hash
  comun.py              # plantillas, permisos por rol y utilidades de las rutas
  rutas/                # pantallas: empresa.py, trabajador.py, publico.py
  servicios/
    nomina.py           # lectura y validación de Excel/CSV, cédula, RIF, montos
    pdf.py              # PDF del recibo con QR de verificación
    firma.py            # interfaz ProveedorFirma + PSCSimulado + esqueleto del PSC acreditado
    recibos.py          # ciclo de vida: generar, firmar, notificar, confirmar, anular, verificar
    facturacion.py      # planes de línea base, tarifa por trabajador y regla anti-salto
    notificaciones.py   # WhatsApp y correo (bandeja en desarrollo)
  plantillas/           # HTML de cada pantalla (Jinja2)
  estaticos/            # estilos.css
herramientas/demo.py    # datos de demostración
pruebas/                # 26 pruebas: unidad + flujo completo + aislamiento entre empresas
documentacion/
  GUIA_DEL_CODIGO.md    # explicación del código, paso a paso
  ARQUITECTURA.md       # decisiones y camino a producción
```

## Pruebas

```bash
pytest -q          # las pruebas están en pruebas/prueba_*.py
```

Cubren: tabla de precios del plan de negocio y que la cuota nunca baje al subir de trabajadores, validación de nómina, firma y detección de documentos alterados, flujo completo de punta a punta, que una empresa no pueda ver datos de otra, CSRF, límite de intentos de OTP y permisos por rol.

## Configuración

| Variable | Por defecto | Uso |
| --- | --- | --- |
| `ENTORNO` | `desarrollo` | `desarrollo` muestra los OTP y la bandeja de mensajes; `produccion` los oculta y activa cookies seguras y HSTS |
| `CLAVE_SECRETA` | (de desarrollo) | Firma de la sesión y de los OTP. **Obligatorio cambiarla en producción** |
| `CARPETA_DATOS` | `./datos` | Base de datos, PDF y llaves del PSC simulado |
| `URL_BASE` | `http://localhost:8000` | URL usada en el QR y en los enlaces a los trabajadores |
| `PROVEEDOR_FIRMA` | `simulado` | `simulado` o `procert` (conector pendiente del contrato) |

## Qué falta para producción

| Tema | Prototipo | Producción |
| --- | --- | --- |
| Firma | `PSCSimulado`: ECDSA con AC propia, firma separada del PDF | PSC acreditado ante SUSCERTE (PROCERT) por API de firma remota; firma **PAdES-B-LT embebida** en el PDF (servicio Java + EU DSS) |
| Sello de tiempo | TSA simulada | TSA del PSC (RFC 3161) |
| Base de datos | SQLite + filtro `empresa_id` en la aplicación (`FiltroEmpresa`) | PostgreSQL 16 en RDS con Row-Level Security |
| Archivos | Disco local, solo lectura | S3 con Object Lock (WORM) 10 años |
| Procesos de lote | En el mismo proceso | Colas SQS + workers |
| Mensajes | Bandeja de demostración | Meta WhatsApp Business API (plantillas aprobadas) + Amazon SES |
| Contraseñas | scrypt | Argon2id |
| Infraestructura | `uvicorn` local | Docker en ECS Fargate, Terraform, CloudFront + WAF |

Antes de salir a producción: opinión legal laboral venezolana sobre el recibo electrónico, contrato con el PSC, prueba de penetración externa y revisión de sanciones OFAC de cada cliente.
