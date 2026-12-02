-- UM-E PostgreSQL role matrix (contract `11` §10.1, gate E6.1).
--
-- This file PROVISIONS the roles the contract defines. None of them existed before, so
-- the Center was running under a single login role — which is exactly what the matrix
-- exists to prevent: one compromised credential should not be able to both serve traffic
-- and migrate schemas and read backups.
--
-- Run as a SUPERUSER (bootstrap only), once per cluster:
--
--   psql "$ADMIN_DSN" \
--        -v umc_runtime_password="$PW_RUNTIME" \
--        -v umc_migrator_password="$PW_MIGRATOR" \
--        -v umc_backup_password="$PW_BACKUP" \
--        -v umc_restore_password="$PW_RESTORE" \
--        -v app_schema=public \
--        -f um/deploy/postgres/roles.sql
--
-- The passwords are NEVER in this file: they arrive as psql variables so the script can be
-- committed. `:"var"` is a quoted literal, so a password containing quotes is safe.
--
-- Idempotent: re-running only updates the password and re-asserts the attributes.

\set ON_ERROR_STOP on

-- ---------------------------------------------------------------- roles
-- CREATE ROLE is cluster-global, so guard each one.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'umc_migrator') THEN
        CREATE ROLE umc_migrator LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'umc_runtime') THEN
        CREATE ROLE umc_runtime LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'umc_backup') THEN
        CREATE ROLE umc_backup LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'umc_restore') THEN
        CREATE ROLE umc_restore LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'umc_readonly_ops') THEN
        CREATE ROLE umc_readonly_ops LOGIN;
    END IF;
END
$$;

-- Passwords come from psql variables. An unset variable is an error, not an empty password.
ALTER ROLE umc_migrator     PASSWORD :'umc_migrator_password';
ALTER ROLE umc_runtime      PASSWORD :'umc_runtime_password';
ALTER ROLE umc_backup       PASSWORD :'umc_backup_password';
ALTER ROLE umc_restore      PASSWORD :'umc_restore_password';
-- `umc_readonly_ops` is a LOGIN role, so it needs a password too. Omitting it left the role
-- unauthenticated ("User has no password assigned") — the CI role-matrix gate caught that on
-- a fresh database, which is exactly why that gate now exists.
ALTER ROLE umc_readonly_ops PASSWORD :'umc_readonly_ops_password';

-- None of them may do more than the contract allows.
ALTER ROLE umc_migrator     NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE umc_runtime      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- A non-superuser physical base backup requires the REPLICATION attribute (the contract
-- says this explicitly: PostgreSQL has no separate "base backup" privilege).
ALTER ROLE umc_backup       NOSUPERUSER NOCREATEDB NOCREATEROLE REPLICATION NOBYPASSRLS;
ALTER ROLE umc_restore      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE umc_readonly_ops NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- `umc_backup` may read server settings (pg_basebackup does); nothing else data-bearing.
GRANT pg_read_all_settings TO umc_backup;

-- Operator diagnostics: statistics only, never table data.
GRANT pg_read_all_stats TO umc_readonly_ops;

-- ---------------------------------------------------------------- schema
-- The migrator owns the application schema; the runtime merely uses it.
--
-- NOTE: psql does NOT interpolate `:'var'` inside a dollar-quoted DO block, so the schema
-- name must be used directly with the quoted-identifier form `:"app_schema"`. An earlier
-- version wrapped this in a DO block and aborted with "syntax error at or near :" — before
-- ANY grant ran, silently leaving login roles with no privileges.
ALTER SCHEMA :"app_schema" OWNER TO umc_migrator;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO umc_runtime;
GRANT USAGE ON SCHEMA public TO umc_readonly_ops;
-- umc_migrator owns it, so it needs no explicit grant.

-- ---------------------------------------------------------------- runtime grants
-- DML on the contract tables, and sequence use for the generated identifiers.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO umc_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO umc_runtime;
-- Future tables created by the migrator inherit the same runtime grants.
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO umc_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO umc_runtime;

-- The contract DENIES DDL/TRUNCATE/ownership to the runtime role. PostgreSQL grants
-- TRUNCATE separately, so revoke it explicitly — it is not covered by table DML grants.
REVOKE TRUNCATE ON ALL TABLES IN SCHEMA public FROM umc_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA public
    REVOKE TRUNCATE ON TABLES FROM umc_runtime;

-- Contract `13` forbids UNLOGGED relations in contract state, and a TEMP table is
-- unlogged by construction. The runtime has no legitimate need for TEMP relations, so the
-- privilege is removed outright rather than merely left unused.
-- NOTE: TEMP is granted to PUBLIC by default, so revoking it from a role alone does
-- nothing — the role still inherits it. It must be taken from PUBLIC first, then granted
-- back only to the migrator (which may legitimately need scratch space while applying a
-- migration).
DO $$
BEGIN
    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT TEMP ON DATABASE %I TO umc_migrator', current_database());
END
$$;

-- Contract `13` §4.4(1): the runtime role must hold NO DELETE on the append-only
-- forensic set, and no TRUNCATE anywhere. A blanket table grant is exactly how those
-- guarantees get lost, so they are revoked explicitly, by name.
--
-- TWO THINGS MAKE THIS ROBUST, and both were learned the hard way:
--
--   1. The revoke is GUARDED against the tables not existing yet. This script is documented
--      to run ONCE on a fresh cluster BEFORE the migrator creates the schema; a bare
--      `REVOKE ... ON route_mapping_versions` then fails with "relation does not exist",
--      and with `ON_ERROR_STOP` the script ABORTS BEFORE THE REVOKE RUNS — leaving the
--      runtime able to DELETE forensic evidence while the script looked successful. The
--      guard makes the grant correct in either order.
--   2. The same revoke is applied to DEFAULT PRIVILEGES, so a forensic table added by a
--      FUTURE migration is not silently re-granted. A one-shot revoke alone only fixes the
--      tables that exist at the moment it runs.
DO $$
DECLARE
    forensic text[] := ARRAY[
        'route_mapping_versions', 'route_mapping_entries',
        'event_graveyard', 'purge_tombstones',
        'security_ledger', 'retention_runs'
    ];
    rel text;
BEGIN
    FOREACH rel IN ARRAY forensic LOOP
        IF to_regclass('public.' || quote_ident(rel)) IS NOT NULL THEN
            EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON public.%I FROM umc_runtime', rel);
        END IF;
        -- Also cover future tables: if this relation is created later by the migrator, the
        -- default privilege must not hand UPDATE/DELETE to the serving role.
        EXECUTE format(
            'ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA public REVOKE UPDATE, DELETE ON TABLES FROM umc_runtime');
    END LOOP;
END
$$;

-- The runtime must not be able to read server files or become another role.
REVOKE pg_read_all_settings, pg_read_all_stats, pg_read_server_files,
       pg_write_server_files, pg_execute_server_program FROM umc_runtime;

-- ---------------------------------------------------------------- backup / restore
-- `umc_backup` runs pg_basebackup: it must NOT hold DML on contract tables.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM umc_backup;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM umc_backup;
REVOKE USAGE ON SCHEMA public FROM umc_backup;

-- `umc_restore` works only inside a quarantine target. It gets NOTHING on the production
-- schema; a quarantine cluster provisions it separately.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM umc_restore;
REVOKE USAGE ON SCHEMA public FROM umc_restore;

-- `umc_readonly_ops` reads allowlisted health views only, never contract tables.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM umc_readonly_ops;
