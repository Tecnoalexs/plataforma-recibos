-- =====================================================================
-- Migración 001 · Módulo de acceso (usuarios y contraseñas)
--
-- Tablas: empresa, rol, usuario, usuario_rol, sesion, codigo_otp,
--         restablecimiento_clave, evento_acceso, correo_saliente
--
-- Seguridad:
--   * La aplicación se conecta con el rol `portal_app`, que NO es dueño
--     de las tablas. Por eso la Row-Level Security (RLS) se le aplica.
--   * Cada transacción declara su empresa con
--       SELECT set_config('app.empresa_id', '<uuid>', true);
--     y las políticas solo dejan ver y escribir filas de esa empresa.
--   * Antes de saber la empresa (al ingresar, al validar una sesión o un
--     enlace de recuperación) se usan funciones SECURITY DEFINER que
--     devuelven solo lo mínimo necesario.
--   * Ninguna contraseña, código ni token se guarda en claro: solo su
--     resumen criptográfico (hash).
-- =====================================================================

-- Empresa de la sesión actual (NULL si no se declaró)
CREATE FUNCTION empresa_actual() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('app.empresa_id', true), '')::uuid
$$;

-- ---------------------------------------------------------------------
-- Empresas (clientes de la plataforma)
-- ---------------------------------------------------------------------
CREATE TABLE empresa (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  rif           varchar(12) NOT NULL UNIQUE CHECK (rif ~ '^[JGVEPC]-[0-9]{8}-[0-9]$'),
  razon_social  text NOT NULL CHECK (length(trim(razon_social)) >= 3),
  activa        boolean NOT NULL DEFAULT true,
  creado_en     timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Roles (catálogo fijo)
-- ---------------------------------------------------------------------
CREATE TABLE rol (
  codigo       text PRIMARY KEY,
  nombre       text NOT NULL,
  descripcion  text NOT NULL
);
INSERT INTO rol (codigo, nombre, descripcion) VALUES
  ('admin',    'Administrador',       'Gestiona usuarios, plan y configuración de la empresa'),
  ('analista', 'Analista de nómina',  'Carga nóminas, gestiona trabajadores y genera recibos'),
  ('firmante', 'Firmante autorizado', 'Firma los lotes de recibos con su certificado');

-- ---------------------------------------------------------------------
-- Usuarios
-- ---------------------------------------------------------------------
CREATE TABLE usuario (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  empresa_id          uuid NOT NULL REFERENCES empresa(id),
  nombre              text NOT NULL CHECK (length(trim(nombre)) >= 3),
  correo              text NOT NULL CHECK (correo = lower(correo) AND correo ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  clave_cifrada       text NOT NULL,              -- scrypt$n$r$p$sal$resumen
  activo              boolean NOT NULL DEFAULT true,
  debe_cambiar_clave  boolean NOT NULL DEFAULT false,
  intentos_fallidos   integer NOT NULL DEFAULT 0 CHECK (intentos_fallidos >= 0),
  bloqueado_hasta     timestamptz,
  ultimo_ingreso      timestamptz,
  clave_cambiada_en   timestamptz NOT NULL DEFAULT now(),
  creado_en           timestamptz NOT NULL DEFAULT now()
);
-- Un correo identifica a una sola persona en toda la plataforma
CREATE UNIQUE INDEX usuario_correo_unico ON usuario (correo);
CREATE INDEX usuario_empresa ON usuario (empresa_id);

CREATE TABLE usuario_rol (
  usuario_id  uuid NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  rol         text NOT NULL REFERENCES rol(codigo),
  empresa_id  uuid NOT NULL REFERENCES empresa(id),
  PRIMARY KEY (usuario_id, rol)
);

-- ---------------------------------------------------------------------
-- Sesiones en el servidor (se pueden cerrar desde el servidor)
-- ---------------------------------------------------------------------
CREATE TABLE sesion (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  empresa_id        uuid NOT NULL REFERENCES empresa(id),
  usuario_id        uuid NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  token_hash        char(64) NOT NULL UNIQUE,     -- SHA-256 del token de la cookie
  creada_en         timestamptz NOT NULL DEFAULT now(),
  ultima_actividad  timestamptz NOT NULL DEFAULT now(),
  expira_en         timestamptz NOT NULL,          -- límite absoluto
  cerrada_en        timestamptz,
  motivo_cierre     text,
  ip                text,
  navegador         text
);
CREATE INDEX sesion_usuario ON sesion (usuario_id) WHERE cerrada_en IS NULL;

-- ---------------------------------------------------------------------
-- Códigos OTP (segundo factor). La "ficha" identifica el ingreso
-- pendiente en el navegador mientras se escribe el código.
-- ---------------------------------------------------------------------
CREATE TABLE codigo_otp (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  empresa_id   uuid NOT NULL REFERENCES empresa(id),
  usuario_id   uuid NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  proposito    text NOT NULL CHECK (proposito IN ('ingreso', 'firma')),
  ficha_hash   char(64) NOT NULL UNIQUE,
  codigo_hash  char(64) NOT NULL,                 -- HMAC-SHA-256 del código
  expira_en    timestamptz NOT NULL,
  intentos     integer NOT NULL DEFAULT 0,
  usado_en     timestamptz,
  anulado_en   timestamptz,
  creado_en    timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Recuperación de contraseña ("olvidé mi contraseña")
-- ---------------------------------------------------------------------
CREATE TABLE restablecimiento_clave (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  empresa_id  uuid NOT NULL REFERENCES empresa(id),
  usuario_id  uuid NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  token_hash  char(64) NOT NULL UNIQUE,
  expira_en   timestamptz NOT NULL,
  usado_en    timestamptz,
  anulado_en  timestamptz,
  ip          text,
  creado_en   timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Bitácora de accesos (ingresos, fallos, bloqueos, cambios de clave…)
-- empresa_id puede ser NULL: intento con un correo que no existe.
-- ---------------------------------------------------------------------
CREATE TABLE evento_acceso (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  empresa_id  uuid REFERENCES empresa(id),
  usuario_id  uuid REFERENCES usuario(id) ON DELETE SET NULL,
  evento      text NOT NULL,
  correo      text,
  ip          text,
  navegador   text,
  detalle     jsonb NOT NULL DEFAULT '{}',
  creado_en   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX evento_acceso_empresa ON evento_acceso (empresa_id, creado_en DESC);

-- ---------------------------------------------------------------------
-- Correos enviados en modo demostración (en producción salen por SMTP)
-- ---------------------------------------------------------------------
CREATE TABLE correo_saliente (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  destino    text NOT NULL,
  asunto     text NOT NULL,
  cuerpo     text NOT NULL,
  creado_en  timestamptz NOT NULL DEFAULT now()
);

-- =====================================================================
-- Row-Level Security: cada empresa solo ve lo suyo
-- =====================================================================
ALTER TABLE empresa                ENABLE ROW LEVEL SECURITY;
ALTER TABLE usuario                ENABLE ROW LEVEL SECURITY;
ALTER TABLE usuario_rol            ENABLE ROW LEVEL SECURITY;
ALTER TABLE sesion                 ENABLE ROW LEVEL SECURITY;
ALTER TABLE codigo_otp             ENABLE ROW LEVEL SECURITY;
ALTER TABLE restablecimiento_clave ENABLE ROW LEVEL SECURITY;
ALTER TABLE evento_acceso          ENABLE ROW LEVEL SECURITY;

CREATE POLICY por_empresa ON empresa                USING (id = empresa_actual());
CREATE POLICY por_empresa ON usuario                USING (empresa_id = empresa_actual()) WITH CHECK (empresa_id = empresa_actual());
CREATE POLICY por_empresa ON usuario_rol            USING (empresa_id = empresa_actual()) WITH CHECK (empresa_id = empresa_actual());
CREATE POLICY por_empresa ON sesion                 USING (empresa_id = empresa_actual()) WITH CHECK (empresa_id = empresa_actual());
CREATE POLICY por_empresa ON codigo_otp             USING (empresa_id = empresa_actual()) WITH CHECK (empresa_id = empresa_actual());
CREATE POLICY por_empresa ON restablecimiento_clave USING (empresa_id = empresa_actual()) WITH CHECK (empresa_id = empresa_actual());
CREATE POLICY por_empresa ON evento_acceso          USING (empresa_id = empresa_actual());

-- =====================================================================
-- Funciones para los pasos en que aún no se conoce la empresa.
-- SECURITY DEFINER: se ejecutan con los permisos del dueño, sin RLS.
-- Devuelven solo las columnas necesarias.
-- =====================================================================

-- Paso 1 del ingreso: buscar al usuario por su correo
CREATE FUNCTION acceso_buscar_por_correo(p_correo text)
RETURNS TABLE (usuario_id uuid, empresa_id uuid, nombre text, clave_cifrada text, activo boolean,
               empresa_activa boolean, intentos_fallidos integer, bloqueado_hasta timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT u.id, u.empresa_id, u.nombre, u.clave_cifrada, u.activo, e.activa, u.intentos_fallidos, u.bloqueado_hasta
  FROM usuario u JOIN empresa e ON e.id = u.empresa_id
  WHERE u.correo = lower(trim(p_correo))
$$;

-- Paso 2 del ingreso: encontrar el código pendiente por la ficha del navegador
CREATE FUNCTION acceso_pendiente_por_ficha(p_ficha_hash text)
RETURNS TABLE (otp_id uuid, usuario_id uuid, empresa_id uuid, codigo_hash char(64), expira_en timestamptz,
               intentos integer, usado_en timestamptz, anulado_en timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id, usuario_id, empresa_id, codigo_hash, expira_en, intentos, usado_en, anulado_en
  FROM codigo_otp WHERE ficha_hash = p_ficha_hash AND proposito = 'ingreso'
$$;

-- En cada petición: validar la cookie de sesión
CREATE FUNCTION acceso_sesion_por_token(p_token_hash text, p_inactividad_minutos integer)
RETURNS TABLE (sesion_id uuid, usuario_id uuid, empresa_id uuid, ultima_actividad timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id, usuario_id, empresa_id, ultima_actividad FROM sesion
  WHERE token_hash = p_token_hash AND cerrada_en IS NULL AND expira_en > now()
    AND ultima_actividad > now() - make_interval(mins => p_inactividad_minutos)
$$;

-- Recuperación de clave: validar el enlace recibido por correo
CREATE FUNCTION acceso_restablecimiento_por_token(p_token_hash text)
RETURNS TABLE (restablecimiento_id uuid, usuario_id uuid, empresa_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id, usuario_id, empresa_id FROM restablecimiento_clave
  WHERE token_hash = p_token_hash AND usado_en IS NULL AND anulado_en IS NULL AND expira_en > now()
$$;

-- Bitácora: permite registrar intentos con correos que no existen (empresa NULL)
CREATE FUNCTION acceso_registrar_evento(p_empresa_id uuid, p_usuario_id uuid, p_evento text, p_correo text,
                                        p_ip text, p_navegador text, p_detalle jsonb)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  INSERT INTO evento_acceso (empresa_id, usuario_id, evento, correo, ip, navegador, detalle)
  VALUES (p_empresa_id, p_usuario_id, p_evento, left(p_correo, 254), p_ip, left(p_navegador, 300), coalesce(p_detalle, '{}'))
$$;

REVOKE ALL ON FUNCTION acceso_buscar_por_correo(text), acceso_pendiente_por_ficha(text),
  acceso_sesion_por_token(text, integer), acceso_restablecimiento_por_token(text),
  acceso_registrar_evento(uuid, uuid, text, text, text, text, jsonb) FROM PUBLIC;

-- =====================================================================
-- Permisos del rol de la aplicación
-- =====================================================================
GRANT USAGE ON SCHEMA public TO portal_app;
GRANT SELECT ON empresa, rol, evento_acceso TO portal_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON usuario, usuario_rol, sesion, codigo_otp, restablecimiento_clave TO portal_app;
GRANT SELECT, INSERT ON correo_saliente TO portal_app;
GRANT EXECUTE ON FUNCTION empresa_actual(), acceso_buscar_por_correo(text), acceso_pendiente_por_ficha(text),
  acceso_sesion_por_token(text, integer), acceso_restablecimiento_por_token(text),
  acceso_registrar_evento(uuid, uuid, text, text, text, text, jsonb) TO portal_app;
