# Arquitectura y decisiones

Este documento resume las decisiones del prototipo y cómo se llega a la arquitectura de producción descrita en el plan de negocio (pestaña "Especificación técnica del portal").

## Decisiones del prototipo

1. **Python + Starlette, sin framework pesado.** Corre con pocas dependencias y se puede migrar a FastAPI sin reescribir: FastAPI está construido sobre Starlette, y las rutas y servicios son funciones simples.
2. **Servicios separados de las rutas.** Toda la lógica de negocio vive en `app/servicios/` (sin HTTP). Las rutas solo validan el formulario, verifican permisos y llaman a un servicio. Así los mismos servicios pueden ejecutarse luego desde un worker de colas.
3. **Interfaz `ProveedorFirma`.** El portal solo conoce `firmar()` y `verificar()`. Cambiar de `PSCSimulado` al PSC acreditado es implementar `PSCAcreditado` y cambiar `PROVEEDOR_FIRMA`.
4. **Aislamiento por empresa en dos capas.** `bd.FiltroEmpresa` rechaza cualquier consulta sin `:empresa_id`, y cada ruta del portal de la empresa usa el `empresa_id` de la sesión, nunca uno que venga del navegador. En PostgreSQL se agrega una tercera capa con Row-Level Security.
5. **Inmutabilidad.** Los estados del recibo solo cambian por transiciones permitidas (`recibos.TRANSICIONES`). El PDF firmado se guarda en modo solo lectura y su hash queda registrado; la verificación pública recalcula el hash y valida la firma.
6. **Evidencias encadenadas.** Cada evento del recibo (generado, firmado, notificado, abierto, confirmado, anulado) guarda el hash del anterior. Alterar o borrar un evento rompe la cadena y el portal lo muestra.
7. **Montos en `Decimal`**, guardados como texto, nunca en coma flotante.
8. **Sin JavaScript.** Las páginas son HTML renderizado en el servidor, lo que permite una política de seguridad de contenido estricta (`script-src 'self'`) y funciona en teléfonos de gama baja.

## Camino a producción

| Paso | Cambio | Esfuerzo estimado |
| --- | --- | --- |
| 1 | `bd.py` sobre PostgreSQL (psycopg 3) + migraciones + políticas RLS por tabla | 1 sprint |
| 2 | Archivos en S3 con Object Lock; URLs firmadas de 5 minutos para descargas | 0,5 sprint |
| 3 | Generar, firmar y notificar como tareas en SQS con un worker | 1 sprint |
| 4 | Servicio de firma (Java + EU DSS) con PAdES-B-LT embebido y conector del PSC | 1–2 sprints, depende de la API del PSC |
| 5 | Adaptadores de WhatsApp Business (plantillas de autenticación y de utilidad) y SES | 0,5 sprint |
| 6 | Docker, Terraform (VPC, ECS, RDS, S3, SQS, KMS, CloudFront, WAF), CI/CD | 1 sprint |
| 7 | Prueba de penetración externa y corrección de hallazgos | 1 sprint |
