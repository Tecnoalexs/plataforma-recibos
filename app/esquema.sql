-- Esquema del prototipo (SQLite). En producción se migra a PostgreSQL 16
-- con Row-Level Security por empresa_id (ver docs/ARQUITECTURA.md).
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS empresa (
  id            TEXT PRIMARY KEY,
  rif           TEXT NOT NULL UNIQUE,
  razon_social  TEXT NOT NULL,
  direccion     TEXT,
  plan          TEXT NOT NULL DEFAULT 'inicio',
  linea_base    INTEGER NOT NULL DEFAULT 20,
  estado        TEXT NOT NULL DEFAULT 'activa',
  creado_en     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usuario (
  id               TEXT PRIMARY KEY,
  empresa_id       TEXT NOT NULL REFERENCES empresa(id),
  nombre           TEXT NOT NULL,
  correo           TEXT NOT NULL UNIQUE,
  clave_cifrada        TEXT NOT NULL,
  roles            TEXT NOT NULL,            -- admin,analista,firmante
  activo           INTEGER NOT NULL DEFAULT 1,
  intentos_fallidos INTEGER NOT NULL DEFAULT 0,
  creado_en        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trabajador (
  id            TEXT PRIMARY KEY,
  empresa_id    TEXT NOT NULL REFERENCES empresa(id),
  cedula        TEXT NOT NULL,
  nombres       TEXT NOT NULL,
  cargo         TEXT,
  fecha_ingreso TEXT,
  fecha_egreso  TEXT,
  correo        TEXT,
  whatsapp      TEXT,
  creado_en     TEXT NOT NULL,
  UNIQUE (empresa_id, cedula)
);
CREATE INDEX IF NOT EXISTS ix_trabajador_cedula ON trabajador(cedula);

CREATE TABLE IF NOT EXISTS lote_nomina (
  id              TEXT PRIMARY KEY,
  empresa_id      TEXT NOT NULL REFERENCES empresa(id),
  numero          INTEGER NOT NULL,
  periodo_desde   TEXT NOT NULL,
  periodo_hasta   TEXT NOT NULL,
  tipo            TEXT NOT NULL,             -- semanal, quincenal, mensual, vacaciones, utilidades, especial
  tasa_bcv        TEXT,                      -- Bs por USD, decimal como texto
  estado          TEXT NOT NULL,             -- con_errores, validado, generado, firmado, notificado
  archivo_nombre  TEXT NOT NULL,
  archivo_sha256  TEXT NOT NULL,
  total_filas     INTEGER NOT NULL DEFAULT 0,
  errores_json    TEXT NOT NULL DEFAULT '[]',
  filas_json      TEXT NOT NULL DEFAULT '[]',
  creado_por      TEXT NOT NULL,
  creado_en       TEXT NOT NULL,
  firmado_por     TEXT,
  firmado_en      TEXT,
  UNIQUE (empresa_id, numero)
);

CREATE TABLE IF NOT EXISTS recibo (
  id               TEXT PRIMARY KEY,
  empresa_id       TEXT NOT NULL REFERENCES empresa(id),
  lote_id          TEXT NOT NULL REFERENCES lote_nomina(id),
  trabajador_id    TEXT NOT NULL REFERENCES trabajador(id),
  estado           TEXT NOT NULL DEFAULT 'borrador',
  total_asig_ves   TEXT NOT NULL DEFAULT '0',
  total_deduc_ves  TEXT NOT NULL DEFAULT '0',
  total_asig_usd   TEXT NOT NULL DEFAULT '0',
  total_deduc_usd  TEXT NOT NULL DEFAULT '0',
  hash_sha256      TEXT,
  archivo_pdf         TEXT,
  codigo_verif     TEXT NOT NULL UNIQUE,
  reemplaza_a      TEXT REFERENCES recibo(id),
  anulado_motivo   TEXT,
  observacion      TEXT,
  creado_en        TEXT NOT NULL,
  firmado_en       TEXT,
  notificado_en    TEXT,
  entregado_en     TEXT,
  confirmado_en    TEXT,
  anulado_en       TEXT
);
CREATE INDEX IF NOT EXISTS ix_recibo_lote ON recibo(lote_id);
CREATE INDEX IF NOT EXISTS ix_recibo_trabajador ON recibo(trabajador_id);

CREATE TABLE IF NOT EXISTS recibo_linea (
  id          TEXT PRIMARY KEY,
  empresa_id  TEXT NOT NULL REFERENCES empresa(id),
  recibo_id   TEXT NOT NULL REFERENCES recibo(id),
  orden       INTEGER NOT NULL,
  codigo      TEXT NOT NULL,
  descripcion TEXT NOT NULL,
  tipo        TEXT NOT NULL CHECK (tipo IN ('asignacion', 'deduccion')),
  moneda      TEXT NOT NULL CHECK (moneda IN ('VES', 'USD')),
  monto       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS firma (
  id               TEXT PRIMARY KEY,
  empresa_id       TEXT NOT NULL REFERENCES empresa(id),
  recibo_id        TEXT NOT NULL REFERENCES recibo(id),
  proveedor        TEXT NOT NULL,
  algoritmo        TEXT NOT NULL,
  firma_b64        TEXT NOT NULL,
  certificado_pem  TEXT NOT NULL,
  firmante_nombre  TEXT NOT NULL,
  sello_tiempo     TEXT NOT NULL,            -- JSON
  creado_en        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidencia (
  id          TEXT PRIMARY KEY,
  empresa_id  TEXT NOT NULL REFERENCES empresa(id),
  recibo_id   TEXT NOT NULL REFERENCES recibo(id),
  evento      TEXT NOT NULL,                 -- generado, firmado, notificado, abierto, otp_enviado, confirmado, anulado
  detalle     TEXT NOT NULL DEFAULT '{}',
  ip          TEXT,
  navegador  TEXT,
  hash_anterior   TEXT NOT NULL,
  hash        TEXT NOT NULL,
  creado_en   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_evidencia_recibo ON evidencia(recibo_id);

CREATE TABLE IF NOT EXISTS otp (
  id          TEXT PRIMARY KEY,
  proposito   TEXT NOT NULL,                 -- ingreso, firma_lote, trabajador_acceso, confirmar_recibo
  sujeto      TEXT NOT NULL,                 -- id del usuario, cédula, id del recibo
  codigo_cifrado   TEXT NOT NULL,
  expira_en   REAL NOT NULL,
  intentos    INTEGER NOT NULL DEFAULT 0,
  usado       INTEGER NOT NULL DEFAULT 0,
  creado_en   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mensaje (
  id          TEXT PRIMARY KEY,
  empresa_id  TEXT,
  canal       TEXT NOT NULL,                 -- whatsapp, correo
  destino     TEXT NOT NULL,
  asunto      TEXT NOT NULL,
  cuerpo      TEXT NOT NULL,
  estado      TEXT NOT NULL DEFAULT 'enviado',
  creado_en   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auditoria (
  id          TEXT PRIMARY KEY,
  empresa_id  TEXT NOT NULL,
  usuario_id  TEXT,
  accion      TEXT NOT NULL,
  objeto      TEXT,
  detalle     TEXT NOT NULL DEFAULT '{}',
  ip          TEXT,
  hash_anterior   TEXT NOT NULL,
  hash        TEXT NOT NULL,
  creado_en   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_auditoria_empresa ON auditoria(empresa_id);
