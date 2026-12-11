# Guía del código

Esta guía explica cómo está hecho el portal, en qué orden conviene leerlo y qué hace cada parte. Todos los nombres que aparecen aquí son los reales del código, así que puedes buscarlos con Ctrl+F en tu editor.

## 1. En qué orden leerlo

1. `app/configuracion.py`: los valores que se pueden cambiar (carpeta de datos, clave secreta, entorno).
2. `app/esquema.sql`: las tablas. Entender los datos ayuda a entender todo lo demás.
3. `app/servicios/recibos.py`: el corazón del sistema, el ciclo de vida de un lote y de un recibo.
4. `app/rutas/empresa.py`: las pantallas de la empresa, que llaman a los servicios.
5. `app/plantillas/empresa/lote.html`: cómo se ve una de esas pantallas.
6. `pruebas/prueba_flujo.py`: el recorrido completo de punta a punta, escrito como prueba.

## 2. Mapa de carpetas

| Carpeta o archivo | Qué contiene |
| --- | --- |
| `app/principal.py` | Punto de entrada. Crea la aplicación (`aplicacion`), activa la sesión y agrega cabeceras de seguridad a cada respuesta. |
| `app/configuracion.py` | Valores leídos de variables de entorno. |
| `app/bd.py` | Conexión a la base de datos y funciones `fila`, `filas`, `ejecutar`, `insertar`, `transaccion`. También `FiltroEmpresa`. |
| `app/esquema.sql` | Las 11 tablas. |
| `app/seguridad.py` | Contraseñas, códigos OTP, protección CSRF y bitácoras encadenadas por hash. |
| `app/comun.py` | Herramientas que usan todas las pantallas: `mostrar`, `redirigir`, `avisar`, `formulario`, `requiere`. |
| `app/rutas/` | Una función por pantalla. `empresa.py`, `trabajador.py`, `publico.py`. |
| `app/servicios/` | La lógica de negocio, sin nada de páginas web: nómina, PDF, firma, recibos, facturación, notificaciones. |
| `app/plantillas/` | El HTML de cada pantalla (Jinja2). |
| `app/estaticos/estilos.css` | Todos los estilos visuales. |
| `herramientas/demo.py` | Crea la empresa de demostración. |
| `pruebas/` | Las pruebas automáticas. |

**Regla de oro:** las rutas solo reciben el formulario, revisan permisos y llaman a un servicio. Los servicios hacen el trabajo. Así la lógica se puede probar sin navegador y, más adelante, ejecutar desde una cola de tareas.

## 3. Qué pasa cuando alguien abre una pantalla

Ejemplo: la firmante abre `/empresa/lotes/abc123`.

1. **`principal.py`** recibe la petición. `SessionMiddleware` lee la cookie `sesion` y `CabecerasSeguridad` prepara las cabeceras de protección.
2. Starlette busca la ruta en la lista `rutas` de `rutas/empresa.py` y encuentra `Route("/empresa/lotes/{id}", lote_detalle)`.
3. **`@requiere()`** (en `comun.py`) se ejecuta antes que la función:
   - si no hay `id_usuario` en la sesión, manda a `/ingresar`;
   - si lo hay, carga el usuario y la empresa en `request.state`;
   - crea `request.state.filtro_empresa`, un `FiltroEmpresa` con el `empresa_id` del usuario;
   - si la pantalla exige un rol (por ejemplo `@requiere("firmante")`) y el usuario no lo tiene, muestra "Sin permiso".
4. **`lote_detalle`** busca el lote con `filtro_empresa.obtener("lote_nomina", id)`. Como el filtro agrega `empresa_id`, un lote de otra empresa simplemente no aparece y se muestra "No encontrado".
5. **`mostrar(request, "empresa/lote.html", {...})`** llena la plantilla con los datos y devuelve el HTML.

## 4. El recorrido de un lote, función por función

| Paso | Pantalla (en `rutas/empresa.py`) | Servicio que hace el trabajo |
| --- | --- | --- |
| Cargar el Excel | `nomina_nueva` | `nomina.leer_tabla` lee el archivo, `nomina.validar_nomina` revisa cada fila, `recibos.crear_lote` guarda el lote |
| Generar borradores | `lote_generar` | `recibos.generar_recibos` crea un recibo por trabajador y su PDF con `pdf.generar_pdf` |
| Pedir código de firma | `lote_solicitar_firma` | `seguridad.crear_codigo_otp` y `notificaciones.enviar` |
| Firmar | `lote_firmar` | `seguridad.verificar_codigo_otp` y `recibos.firmar_lote`, que llama a `firma.proveedor().firmar(...)` por cada PDF |
| Notificar | `lote_notificar` | `recibos.notificar_lote` y `notificaciones.enviar_a_trabajador` |

Y del lado del trabajador (`rutas/trabajador.py`):

| Paso | Pantalla | Servicio |
| --- | --- | --- |
| Pedir código | `acceso` | `seguridad.crear_codigo_otp` (propósito `trabajador_acceso`) |
| Entrar | `codigo` | `seguridad.verificar_codigo_otp` |
| Abrir el recibo | `ver_recibo` | `recibos.marcar_abierto` (pasa a "entregado") |
| Confirmar | `solicitar_confirmacion` y `confirmar` | `recibos.confirmar` |

La verificación pública (`rutas/publico.py`, función `verificar`) llama a `recibos.verificar`. Esa función recalcula el hash del PDF guardado y valida la firma y el sello de tiempo.

## 5. Estados del recibo

Están en el diccionario `TRANSICIONES` de `servicios/recibos.py`. La función `_cambiar_estado` rechaza cualquier cambio que no esté en esa lista.

```
borrador → firmado → notificado → entregado → confirmado
     \         \          \            \           \
      └─────────┴──────────┴────────────┴───────────┴──→ anulado
```

Cuando se anula un recibo, el siguiente lote del mismo período y tipo lo reemplaza automáticamente: `generar_recibos` busca un recibo anulado del mismo trabajador y llena la columna `reemplaza_a`.

## 6. Dónde está cada protección

| Protección | Dónde |
| --- | --- |
| Una empresa no ve datos de otra | `FiltroEmpresa` en `bd.py` rechaza toda consulta sin `:empresa_id` |
| Permisos por rol | `requiere("admin", "firmante", ...)` en `comun.py` |
| Contraseñas cifradas | `cifrar_clave` y `verificar_clave` en `seguridad.py` (scrypt) |
| Códigos OTP de 6 dígitos, 5 minutos, 3 intentos | `crear_codigo_otp` y `verificar_codigo_otp` en `seguridad.py` |
| Formularios no falsificables (CSRF) | `obtener_token_csrf` genera la ficha; `formulario()` en `comun.py` la comprueba en cada envío |
| Evidencias que no se pueden alterar | `registrar_evidencia` encadena cada evento con el hash del anterior; `verificar_cadena` lo comprueba |
| PDF inmutable | `firmar_lote` lo guarda como solo lectura y registra su hash SHA-256 |
| Cabeceras del navegador | `CabecerasSeguridad` en `principal.py` |

## 7. Cómo agregar una pantalla nueva

Ejemplo: una página de ayuda para la empresa en `/empresa/ayuda`.

**1.** En `app/rutas/empresa.py`, agrega la función:

```python
@requiere()
async def ayuda(request: Request):
    """Pantalla /empresa/ayuda: preguntas frecuentes."""
    return mostrar(request, "empresa/ayuda.html")
```

**2.** En la lista `rutas` del final del mismo archivo, agrega la ruta:

```python
    Route("/empresa/ayuda", ayuda),
```

**3.** Crea la plantilla `app/plantillas/empresa/ayuda.html`:

```html
{% extends "empresa/_base.html" %}
{% block titulo %}Ayuda{% endblock %}
{% block contenido %}
<h1>Ayuda</h1>
<p class="sub">Escribe aquí las preguntas frecuentes.</p>
{% endblock %}
```

**4.** Si quieres que aparezca en el menú, agrega un enlace en `app/plantillas/empresa/_base.html`.

Si la pantalla recibe un formulario, empieza con `datos = await formulario(request)` y responde `prohibido()` si devuelve `None`. Así queda protegida contra CSRF, como las demás.

## 8. Pruebas

```bash
pytest -q
```

`pytest.ini` indica que las pruebas están en `pruebas/`, en archivos `prueba_*.py` con funciones `prueba_*`. Cada vez que cambies algo, córrelas: si algo se rompió, te dicen qué y dónde.

`pruebas/conftest.py` prepara una base de datos temporal y trae ayudas como `registrar_y_entrar`, `leer_csrf`, `ultimo_codigo` y `crear_excel`.

## 9. Glosario: lo que queda en inglés y qué significa

Estas palabras no se pueden traducir porque son parte de Python, de SQL o de las bibliotecas.

| Término | Qué significa |
| --- | --- |
| `def` | Define una función |
| `async def` / `await` | Función que puede esperar (leer un archivo subido, por ejemplo) sin bloquear el servidor |
| `class` | Define una clase (un molde de objetos) |
| `return` | Devuelve un resultado |
| `import` / `from ... import` | Trae código de otro archivo o biblioteca |
| `if` / `elif` / `else` | Si / si no, si / si no |
| `for ... in` | Repite para cada elemento |
| `try` / `except` / `raise` | Intenta algo / atrapa un error / lanza un error |
| `with` | Abre algo y lo cierra solo al terminar (por ejemplo `with bd.transaccion() as con:`) |
| `None`, `True`, `False` | Nada, verdadero, falso |
| `self` | El propio objeto, dentro de una clase |
| `@algo` | Decorador: envuelve una función para agregarle algo, como `@requiere()` |
| `request` | La petición que llega del navegador (Starlette) |
| `request.session` | La sesión del usuario, guardada en una cookie firmada |
| `request.state` | Datos que `requiere` deja preparados para la pantalla |
| `Route` | Une una dirección (URL) con una función |
| `Starlette` | La biblioteca web sobre la que funciona el portal |
| `uvicorn` | El servidor que ejecuta la aplicación |
| `Jinja2` | El sistema de plantillas HTML (`{{ variable }}`, `{% if %}`, `{% for %}`) |
| `openpyxl` | Lee y escribe archivos Excel |
| `reportlab` | Genera los PDF |
| `cryptography` | Firma, certificados y sellos de tiempo |
| `pytest` | Ejecuta las pruebas |
| `SELECT`, `INSERT`, `UPDATE`, `WHERE`, `JOIN` | SQL: consultar, insertar, actualizar, filtrar y unir tablas |
| `hash` | Huella digital de un archivo: si cambia un solo byte, cambia el hash |
| `OTP` | Código de un solo uso (*one-time password*) |
| `CSRF` | Ataque en el que otra página envía un formulario en tu nombre; la ficha CSRF lo impide |
| `PAdES` | Estándar de firma electrónica dentro de un PDF |
| `TSA` | Autoridad de sellado de tiempo: certifica la fecha y hora de la firma |
