-- =====================================================================
-- Migración 002 · Seguridad del acceso
--
--   * Argon2id: clave_cifrada ahora guarda `$argon2id$…`. Las claves scrypt
--     antiguas se siguen aceptando y se re-cifran al ingresar (código Python).
--   * Roles nuevos: superadmin (máximo de cada empresa), trabajador y
--     operador (de la plataforma). Catálogo de permisos por rol.
--   * Trabajadores: ingresan con su número de documento; el correo pasa a
--     ser opcional para ellos.
--   * Verificación del correo electrónico.
--   * 2FA con TOTP (Google/Microsoft Authenticator): secreto cifrado,
--     anti-repetición y códigos de recuperación de un solo uso.
--   * Límite de intentos por IP.
--   * Tabla preparada para Passkeys (WebAuthn).
--   * Operador de la plataforma: crea y suspende empresas mediante funciones
--     que verifican su sesión dentro de la base de datos y que nunca
--     devuelven datos internos de las empresas.
-- =====================================================================

-- ---------------------------------------------------------------------
-- Empresa de la plataforma (donde viven los operadores)
-- ---------------------------------------------------------------------
ALTER TABLE empresa ADD COLUMN es_plataforma boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX empresa_una_plataforma ON empresa (es_plataforma) WHERE es_plataforma;

-- ---------------------------------------------------------------------
-- Roles y permisos
-- ---------------------------------------------------------------------
ALTER TABLE rol
  ADD COLUMN requiere_totp   boolean NOT NULL DEFAULT false,   -- 2FA con autenticador obligatorio
  ADD COLUMN solo_plataforma boolean NOT NULL DEFAULT false,   -- solo en la empresa de la plataforma
  ADD COLUMN orden           integer NOT NULL DEFAULT 50;

UPDATE rol SET requiere_totp = true, orden = 20 WHERE codigo = 'admin';
UPDATE rol SET orden = 30 WHERE codigo = 'analista';
UPDATE rol SET orden = 40 WHERE codigo = 'firmante';
INSERT INTO rol (codigo, nombre, descripcion, requiere_totp, solo_plataforma, orden) VALUES
  ('superadmin', 'Superadministrador',       'Rol máximo de la empresa: gestiona administradores y permisos', true,  false, 10),
  ('trabajador', 'Trabajador',               'Consulta y confirma sus propios recibos',                        false, false, 60),
  ('operador',   'Operador de la plataforma','Crea y suspende empresas; no ve datos internos de las empresas', true,  true,  0);

CREATE TABLE permiso (
  codigo       text PRIMARY KEY,
  descripcion  text NOT NULL
);
INSERT INTO permiso (codigo, descripcion) VALUES
  ('usuarios.ver',         'Ver la lista de usuarios de la empresa'),
  ('usuarios.gestionar',   'Crear, activar, desactivar y desbloquear usuarios'),
  ('usuarios.roles_admin', 'Asignar o quitar los roles Superadministrador y Administrador'),
  ('bitacora.ver',         'Ver la bitácora de accesos de la empresa'),
  ('nomina.gestionar',     'Cargar nóminas, gestionar trabajadores y generar recibos'),
  ('recibos.firmar',       'Firmar lotes de recibos'),
  ('recibos.propios',      'Ver y confirmar sus propios recibos'),
  ('plataforma.empresas',  'Crear, suspender y reactivar empresas');

CREATE TABLE rol_permiso (
  rol      text NOT NULL REFERENCES rol(codigo) ON DELETE CASCADE,
  permiso  text NOT NULL REFERENCES permiso(codigo) ON DELETE CASCADE,
  PRIMARY KEY (rol, permiso)
);
INSERT INTO rol_permiso (rol, permiso) VALUES
  ('superadmin', 'usuarios.ver'), ('superadmin', 'usuarios.gestionar'), ('superadmin', 'usuarios.roles_admin'),
  ('superadmin', 'bitacora.ver'),
  ('admin', 'usuarios.ver'), ('admin', 'usuarios.gestionar'), ('admin', 'bitacora.ver'),
  ('analista', 'nomina.gestionar'),
  ('firmante', 'recibos.firmar'),
  ('trabajador', 'recibos.propios'),
  ('operador', 'plataforma.empresas');

-- Un rol de operador solo puede existir en la empresa de la plataforma
CREATE FUNCTION verificar_rol_permitido() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE es_pl boolean; solo_pl boolean;
BEGIN
  SELECT es_plataforma INTO es_pl FROM empresa WHERE id = NEW.empresa_id;
  SELECT solo_plataforma INTO solo_pl FROM rol WHERE codigo = NEW.rol;
  IF solo_pl AND NOT es_pl THEN
    RAISE EXCEPTION 'El rol % solo existe en la plataforma', NEW.rol USING ERRCODE = 'check_violation';
  END IF;
  IF es_pl AND NOT solo_pl THEN
    RAISE EXCEPTION 'En la plataforma solo hay operadores' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER usuario_rol_permitido BEFORE INSERT OR UPDATE ON usuario_rol
  FOR EACH ROW EXECUTE FUNCTION verificar_rol_permitido();

-- ---------------------------------------------------------------------
-- Usuarios: documento, correo opcional, verificación y TOTP
-- ---------------------------------------------------------------------
ALTER TABLE usuario ALTER COLUMN correo DROP NOT NULL;
ALTER TABLE usuario DROP CONSTRAINT usuario_correo_check;
ALTER TABLE usuario ADD CONSTRAINT usuario_correo_formato
  CHECK (correo IS NULL OR (correo = lower(correo) AND correo ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'));

ALTER TABLE usuario
  ADD COLUMN tipo_documento        text CHECK (tipo_documento IN ('cedula', 'pasaporte', 'carne_extranjeria', 'dni')),
  ADD COLUMN documento             text CHECK (documento ~ '^[A-Z0-9]{6,15}$'),
  ADD COLUMN correo_verificado_en  timestamptz,
  ADD COLUMN totp_secreto          text,          -- cifrado con AES-256-GCM (clave fuera de la base)
  ADD COLUMN totp_activado_en      timestamptz,
  ADD COLUMN totp_ultimo_paso      bigint;        -- último paso de 30 s aceptado: impide reusar un código
ALTER TABLE usuario ADD CONSTRAINT usuario_tiene_identificador CHECK (correo IS NOT NULL OR documento IS NOT NULL);
ALTER TABLE usuario ADD CONSTRAINT usuario_documento_completo CHECK ((documento IS NULL) = (tipo_documento IS NULL));
-- Un documento identifica a una sola persona en toda la plataforma (igual que el correo)
CREATE UNIQUE INDEX usuario_documento_unico ON usuario (documento) WHERE documento IS NOT NULL;

-- ---------------------------------------------------------------------
-- Ingreso pendiente: cómo se verifica el segundo paso
-- ---------------------------------------------------------------------
ALTER TABLE codigo_otp ALTER COLUMN codigo_hash DROP NOT NULL;
ALTER TABLE codigo_otp ADD COLUMN metodo text NOT NULL DEFAULT 'correo' CHECK (metodo IN ('correo', 'totp'));

-- ---------------------------------------------------------------------
-- Códigos de recuperación del 2FA (10 por usuario, un solo uso)
-- ---------------------------------------------------------------------
CREATE TABLE codigo_recuperacion (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  empresa_id   uuid NOT NULL REFERENCES empresa(id),
  usuario_id   uuid NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  codigo_hash  char(64) NOT NULL,                 -- HMAC-SHA-256 del código
  usado_en     timestamptz,
  creado_en    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (usuario_id, codigo_hash)
);

-- ---------------------------------------------------------------------
-- Verificación del correo electrónico
-- ---------------------------------------------------------------------
CREATE TABLE verificacion_correo (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  empresa_id  uuid NOT NULL REFERENCES empresa(id),
  usuario_id  uuid NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  correo      text NOT NULL,
  token_hash  char(64) NOT NULL UNIQUE,
  expira_en   timestamptz NOT NULL,
  usado_en    timestamptz,
  anulado_en  timestamptz,
  creado_en   timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Intentos por IP (sin empresa: frena ataques contra muchas cuentas a la vez)
-- La aplicación no la lee ni la escribe directamente: solo por funciones.
-- ---------------------------------------------------------------------
CREATE TABLE intento_ip (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  ip         text NOT NULL,
  tipo       text NOT NULL CHECK (tipo IN ('ingreso', 'codigo', 'recuperacion', 'verificacion')),
  creado_en  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX intento_ip_busqueda ON intento_ip (ip, tipo, creado_en DESC);

-- ---------------------------------------------------------------------
-- Passkeys (WebAuthn): credenciales registradas por usuario
-- ---------------------------------------------------------------------
CREATE TABLE credencial_webauthn (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  empresa_id     uuid NOT NULL REFERENCES empresa(id),
  usuario_id     uuid NOT NULL REFERENCES usuario(id) ON DELETE CASCADE,
  credencial_id  bytea NOT NULL UNIQUE,           -- id de la credencial que entrega el navegador
  clave_publica  bytea NOT NULL,                  -- COSE; nunca hay clave privada en el servidor
  contador       bigint NOT NULL DEFAULT 0,       -- signCount, detecta autenticadores clonados
  transportes    text[] NOT NULL DEFAULT '{}',
  aaguid         uuid,
  nombre         text NOT NULL DEFAULT 'Llave de acceso',
  creada_en      timestamptz NOT NULL DEFAULT now(),
  ultimo_uso     timestamptz
);

-- =====================================================================
-- Row-Level Security de las tablas nuevas
-- =====================================================================
ALTER TABLE codigo_recuperacion ENABLE ROW LEVEL SECURITY;
ALTER TABLE verificacion_correo ENABLE ROW LEVEL SECURITY;
ALTER TABLE credencial_webauthn ENABLE ROW LEVEL SECURITY;
ALTER TABLE intento_ip          ENABLE ROW LEVEL SECURITY;   -- sin políticas: portal_app no ve nada
CREATE POLICY por_empresa ON codigo_recuperacion USING (empresa_id = empresa_actual()) WITH CHECK (empresa_id = empresa_actual());
CREATE POLICY por_empresa ON verificacion_correo USING (empresa_id = empresa_actual()) WITH CHECK (empresa_id = empresa_actual());
CREATE POLICY por_empresa ON credencial_webauthn USING (empresa_id = empresa_actual()) WITH CHECK (empresa_id = empresa_actual());

-- =====================================================================
-- Funciones de acceso (antes de conocer la empresa)
-- =====================================================================

-- Ingreso: el identificador puede ser el correo (personal de la empresa) o el documento (trabajadores)
CREATE FUNCTION acceso_buscar_por_identificador(p_identificador text)
RETURNS TABLE (usuario_id uuid, empresa_id uuid, nombre text, correo text, clave_cifrada text, activo boolean,
               empresa_activa boolean, intentos_fallidos integer, bloqueado_hasta timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT u.id, u.empresa_id, u.nombre, u.correo, u.clave_cifrada, u.activo, e.activa, u.intentos_fallidos, u.bloqueado_hasta
  FROM usuario u JOIN empresa e ON e.id = u.empresa_id
  WHERE u.correo = lower(trim(p_identificador))
     OR u.documento = upper(regexp_replace(p_identificador, '[^A-Za-z0-9]', '', 'g'))
  LIMIT 1
$$;

-- El ingreso pendiente ahora indica el método del segundo paso
DROP FUNCTION acceso_pendiente_por_ficha(text);
CREATE FUNCTION acceso_pendiente_por_ficha(p_ficha_hash text)
RETURNS TABLE (otp_id uuid, usuario_id uuid, empresa_id uuid, codigo_hash char(64), expira_en timestamptz,
               intentos integer, usado_en timestamptz, anulado_en timestamptz, metodo text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id, usuario_id, empresa_id, codigo_hash, expira_en, intentos, usado_en, anulado_en, metodo
  FROM codigo_otp WHERE ficha_hash = p_ficha_hash AND proposito = 'ingreso'
$$;

-- Verificación del correo desde el enlace
CREATE FUNCTION acceso_verificacion_por_token(p_token_hash text)
RETURNS TABLE (verificacion_id uuid, usuario_id uuid, empresa_id uuid, correo text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id, usuario_id, empresa_id, correo FROM verificacion_correo
  WHERE token_hash = p_token_hash AND usado_en IS NULL AND anulado_en IS NULL AND expira_en > now()
$$;

-- Límite por IP: registra un intento fallido y limpia los de más de un día
CREATE FUNCTION acceso_registrar_intento_ip(p_ip text, p_tipo text)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  DELETE FROM intento_ip WHERE creado_en < now() - interval '1 day';
  INSERT INTO intento_ip (ip, tipo) VALUES (left(coalesce(p_ip, 'desconocida'), 64), p_tipo);
$$;

CREATE FUNCTION acceso_intentos_ip(p_ip text, p_tipo text, p_minutos integer)
RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT count(*)::integer FROM intento_ip
  WHERE ip = left(coalesce(p_ip, 'desconocida'), 64) AND tipo = p_tipo
    AND creado_en > now() - make_interval(mins => p_minutos)
$$;

-- =====================================================================
-- Plataforma: el operador gestiona empresas sin ver sus datos internos.
-- Cada función verifica, dentro de la base de datos, que el token de la
-- sesión pertenece a un operador activo con el autenticador activado.
-- =====================================================================
CREATE FUNCTION plataforma_operador(p_token_hash text) RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_usuario uuid;
BEGIN
  SELECT s.usuario_id INTO v_usuario
  FROM sesion s
  JOIN usuario u ON u.id = s.usuario_id AND u.activo AND u.totp_activado_en IS NOT NULL
  JOIN empresa e ON e.id = s.empresa_id AND e.es_plataforma
  JOIN usuario_rol ur ON ur.usuario_id = u.id AND ur.rol = 'operador'
  WHERE s.token_hash = p_token_hash AND s.cerrada_en IS NULL AND s.expira_en > now();
  IF v_usuario IS NULL THEN
    RAISE EXCEPTION 'Sesión de operador no válida' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN v_usuario;
END $$;

-- Lista de empresas: solo datos de registro, nunca nombres de trabajadores ni recibos
CREATE FUNCTION plataforma_listar_empresas(p_token_hash text)
RETURNS TABLE (empresa_id uuid, rif text, razon_social text, activa boolean, creado_en timestamptz, usuarios bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  PERFORM plataforma_operador(p_token_hash);
  RETURN QUERY
    SELECT e.id, e.rif::text, e.razon_social, e.activa, e.creado_en,
           (SELECT count(*) FROM usuario u WHERE u.empresa_id = e.id)
    FROM empresa e WHERE NOT e.es_plataforma ORDER BY e.razon_social;
END $$;

-- Alta de una empresa con su primer Superadministrador (clave temporal ya cifrada por la aplicación)
CREATE FUNCTION plataforma_crear_empresa(p_token_hash text, p_rif text, p_razon text, p_nombre text,
                                         p_correo text, p_clave_cifrada text)
RETURNS TABLE (empresa_id uuid, usuario_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_op uuid; v_emp uuid; v_usr uuid; v_pl uuid;
BEGIN
  v_op := plataforma_operador(p_token_hash);
  INSERT INTO empresa (rif, razon_social) VALUES (upper(trim(p_rif)), trim(p_razon)) RETURNING id INTO v_emp;
  INSERT INTO usuario (empresa_id, nombre, correo, clave_cifrada, debe_cambiar_clave)
    VALUES (v_emp, trim(p_nombre), lower(trim(p_correo)), p_clave_cifrada, true) RETURNING id INTO v_usr;
  INSERT INTO usuario_rol (usuario_id, rol, empresa_id) VALUES (v_usr, 'superadmin', v_emp), (v_usr, 'admin', v_emp);
  SELECT id INTO v_pl FROM empresa WHERE es_plataforma;
  INSERT INTO evento_acceso (empresa_id, usuario_id, evento, detalle)
    VALUES (v_pl, v_op, 'empresa_creada', jsonb_build_object('empresa_id', v_emp, 'rif', upper(trim(p_rif)))),
           (v_emp, v_usr, 'usuario_creado', jsonb_build_object('roles', '["superadmin","admin"]'::jsonb, 'por', 'plataforma'));
  RETURN QUERY SELECT v_emp, v_usr;
END $$;

-- Suspender o reactivar: al suspender se cierran todas las sesiones de la empresa
CREATE FUNCTION plataforma_cambiar_estado_empresa(p_token_hash text, p_empresa_id uuid, p_activa boolean)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_op uuid; v_pl uuid;
BEGIN
  v_op := plataforma_operador(p_token_hash);
  UPDATE empresa SET activa = p_activa WHERE id = p_empresa_id AND NOT es_plataforma;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Empresa no encontrada' USING ERRCODE = 'no_data_found';
  END IF;
  IF NOT p_activa THEN
    UPDATE sesion SET cerrada_en = now(), motivo_cierre = 'empresa_suspendida'
    WHERE empresa_id = p_empresa_id AND cerrada_en IS NULL;
  END IF;
  SELECT id INTO v_pl FROM empresa WHERE es_plataforma;
  INSERT INTO evento_acceso (empresa_id, usuario_id, evento, detalle)
    VALUES (v_pl, v_op, CASE WHEN p_activa THEN 'empresa_reactivada' ELSE 'empresa_suspendida' END,
            jsonb_build_object('empresa_id', p_empresa_id));
END $$;

REVOKE ALL ON FUNCTION acceso_buscar_por_identificador(text), acceso_pendiente_por_ficha(text),
  acceso_verificacion_por_token(text), acceso_registrar_intento_ip(text, text), acceso_intentos_ip(text, text, integer),
  plataforma_operador(text), plataforma_listar_empresas(text),
  plataforma_crear_empresa(text, text, text, text, text, text), plataforma_cambiar_estado_empresa(text, uuid, boolean),
  verificar_rol_permitido() FROM PUBLIC;

-- =====================================================================
-- Permisos del rol de la aplicación
-- =====================================================================
GRANT SELECT ON permiso, rol_permiso TO portal_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON codigo_recuperacion, verificacion_correo, credencial_webauthn TO portal_app;
GRANT EXECUTE ON FUNCTION acceso_buscar_por_identificador(text), acceso_pendiente_por_ficha(text),
  acceso_verificacion_por_token(text), acceso_registrar_intento_ip(text, text), acceso_intentos_ip(text, text, integer),
  plataforma_operador(text), plataforma_listar_empresas(text),
  plataforma_crear_empresa(text, text, text, text, text, text), plataforma_cambiar_estado_empresa(text, uuid, boolean)
  TO portal_app;

-- =====================================================================
-- Datos existentes: antes todos los administradores eran iguales. Para no
-- quitarle a nadie lo que ya podía hacer, en cada empresa sin
-- Superadministrador, sus administradores pasan a serlo.
-- =====================================================================
INSERT INTO usuario_rol (usuario_id, rol, empresa_id)
SELECT ur.usuario_id, 'superadmin', ur.empresa_id FROM usuario_rol ur
WHERE ur.rol = 'admin'
  AND NOT EXISTS (SELECT 1 FROM usuario_rol x WHERE x.empresa_id = ur.empresa_id AND x.rol = 'superadmin');
