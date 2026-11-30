-- =============================================================================
-- Aegis Enterprise AI — Non-Superuser Runtime Role & Least-Privilege RLS Grants
-- Remediates INF-09: Prevents PostgreSQL SUPERUSER / BYPASSRLS runtime connections
--
-- Role Separation:
--   1. aegis_migrator     : Schema/DDL owner (never used by runtime microservices)
--   2. aegis_app_runtime  : NOLOGIN group role bound by RLS policies
--   3. aegis_service_user : LOGIN runtime role (NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS)
-- =============================================================================

-- 1. Ensure schema owner role exists (created automatically when POSTGRES_USER=aegis_migrator)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_migrator') THEN
        CREATE ROLE aegis_migrator LOGIN CREATEDB CREATEROLE;
    END IF;
END
$$;

-- 2. Ensure NOLOGIN RLS policy group role exists and cannot bypass RLS
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app_runtime') THEN
        CREATE ROLE aegis_app_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    ELSE
        ALTER ROLE aegis_app_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- 3. Provision least-privilege runtime login role (strictly NOBYPASSRLS & NOSUPERUSER)
DO $$
DECLARE
    v_pwd text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_service_user') THEN
        CREATE ROLE aegis_service_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT;
    ELSE
        ALTER ROLE aegis_service_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT;
    END IF;

    -- Prefer explicit session GUC (`SET aegis.service_db_password = ...`), falling back to
    -- container initdb environment variables (`AEGIS_SERVICE_DB_PASSWORD` / `POSTGRES_PASSWORD`).
    v_pwd := NULLIF(current_setting('aegis.service_db_password', true), '');
    IF v_pwd IS NULL THEN
        BEGIN
            CREATE TEMP TABLE IF NOT EXISTS _aegis_init_service_pwd (val text) ON COMMIT DROP;
            TRUNCATE TABLE _aegis_init_service_pwd;
            COPY _aegis_init_service_pwd FROM PROGRAM
                'sh -c ''val="${AEGIS_SERVICE_DB_PASSWORD:-${POSTGRES_PASSWORD:-}}"; [ -n "$val" ] && printf "%s" "$val" | base64 | tr -d "\r\n" || true''';
            SELECT CASE
                       WHEN val IS NOT NULL AND length(val) > 0
                       THEN convert_from(decode(val, 'base64'), 'UTF8')
                       ELSE NULL
                   END
              INTO v_pwd
              FROM _aegis_init_service_pwd
             LIMIT 1;
            DROP TABLE IF EXISTS _aegis_init_service_pwd;
        EXCEPTION
            WHEN insufficient_privilege OR OTHERS THEN
                v_pwd := NULL;
        END;
    END IF;

    IF v_pwd IS NOT NULL THEN
        EXECUTE format('ALTER ROLE aegis_service_user WITH PASSWORD %L', v_pwd);
    END IF;
END
$$;

GRANT aegis_app_runtime TO aegis_service_user;

-- 4. Lock down public schema and apply 001_rls_schema.sql least-privilege table grants
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO aegis_migrator;
GRANT USAGE ON SCHEMA public TO aegis_app_runtime, aegis_service_user;

DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT tablename
          FROM pg_tables
         WHERE schemaname = 'public'
    LOOP
        IF r.tablename = 'audit_ledger' THEN
            -- WORM append-only audit ledger: forbid UPDATE, DELETE, and TRUNCATE at privilege layer
            EXECUTE format(
                'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.%I FROM PUBLIC, aegis_app_runtime, aegis_service_user',
                r.tablename
            );
            EXECUTE format(
                'GRANT SELECT, INSERT ON TABLE public.%I TO aegis_app_runtime, aegis_service_user',
                r.tablename
            );
        ELSE
            EXECUTE format(
                'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO aegis_app_runtime, aegis_service_user',
                r.tablename
            );
        END IF;
    END LOOP;
END
$$;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aegis_app_runtime, aegis_service_user;

ALTER DEFAULT PRIVILEGES FOR ROLE aegis_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO aegis_app_runtime, aegis_service_user;

ALTER DEFAULT PRIVILEGES FOR ROLE aegis_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO aegis_app_runtime, aegis_service_user;

-- 5. Fail-closed verification gate: abort initdb if runtime role has elevated privileges
DO $$
DECLARE
    v_super boolean;
    v_bypassrls boolean;
    v_createdb boolean;
    v_createrole boolean;
BEGIN
    SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole
      INTO v_super, v_bypassrls, v_createdb, v_createrole
      FROM pg_roles
     WHERE rolname = 'aegis_service_user';

    IF v_super OR v_bypassrls OR v_createdb OR v_createrole THEN
        RAISE EXCEPTION 'SECURITY VIOLATION: aegis_service_user must be NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS';
    END IF;
END
$$;
