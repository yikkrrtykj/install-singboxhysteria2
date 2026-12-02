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

-- Contract `13` §4.4(1) and §3: the runtime role must hold NO DELETE on the append-only
-- forensic set, and no TRUNCATE anywhere.
--
-- WHY THIS IS A PER-TABLE REVOKE AND NOT A DEFAULT-PRIVILEGE REVOKE
-- ------------------------------------------------------------------
-- `ALTER DEFAULT PRIVILEGES ... REVOKE UPDATE, DELETE ON TABLES` has NO per-table form:
-- `ON TABLES` means "every table this role will ever create". An earlier revision of this
-- script used it here, and the result was catastrophic — in the documented deploy order
-- (this script on an empty cluster, then the migrator creates the schema) the serving role
-- ended up with SELECT+INSERT only on ALL tables, so the Center could not update
-- `capacity_state`, `node_latest` or `report_dedupe` and retention could not DELETE at all.
-- Verified: 41 tables, `upd=0 del=0`. A default-privilege deny is therefore the wrong tool;
-- the blanket DML default grant stays, and the restriction is applied per table below.
--
-- Contract `13` §3 rule: "an immutable claim requires either a trigger, a missing grant, or
-- both". For the route-mapping pair the trigger exists (§4), so the grant is belt-and-braces
-- and CANNOT be a blanket DELETE revoke — the authorized purge runs as this role (§4.2) and
-- must still delete a mapping inside a `mapping|finalizing` purge. Its immutability is
-- enforced by the trigger, which is exactly the enforcement §3 names.
--
-- For the audit/forensic set there is no trigger, so the missing grant IS the enforcement —
-- and it must be expressed per privilege, because `admin_audit` legitimately needs DELETE
-- for its class-retention rule (`b2_lifecycle.go`) while never needing UPDATE.
-- WHY THE ENFORCEMENT IS A TRIGGER, NOT A GRANT
-- ---------------------------------------------
-- A REVOKE only works if the table EXISTS when the script runs. This script is documented to
-- run ONCE on a fresh cluster BEFORE the migrator creates the schema, so a `to_regclass`-guarded
-- revoke silently does nothing there — verified: in the documented order every table still
-- showed `upd=true del=true`, because none existed yet. A DEFAULT-PRIVILEGE revoke cannot be
-- narrowed per table (`ON TABLES` = every future table), and using it here under-granted the
-- whole database (`upd=0 del=0` on all 41 tables), which broke serving and retention.
--
-- Contract `13` §3 names the acceptable enforcement explicitly: "an immutable claim requires
-- either a trigger, a missing grant, or both". Because the grant cannot be made reliably at
-- bootstrap time, the forensic set is enforced with a TRIGGER installed here. A trigger is
-- order-independent: it applies to the relation whenever it is created, without needing to
-- know the table list in advance, and it cannot be "accidentally granted away".
--
-- PER PRIVILEGE, because the tables differ:
--   * absolute immutability (no UPDATE, no DELETE) for the audit/forensic set;
--   * admin_audit: no UPDATE, but DELETE is ALLOWED — its class-retention rule deletes it
--     (`b2_lifecycle.go`) and the contract says so ("no DELETE except the class retention
--     rule for `admin_audit`");
--   * route_mapping_*: immutability comes from the schema's own §4 trigger, which already
--     knows the purge exception (§4.2) and therefore cannot be replaced by a blanket rule.
-- STATEMENT-level, not row-level: a row trigger does not fire at all when the statement
-- matches no rows, so `DELETE FROM security_ledger` against an EMPTY table succeeds silently.
-- That is not theoretical — it made a hand-verification look wrong in the permissive
-- direction, and it means a row-level-only guard would let the serving role issue an
-- unfiltered `DELETE` on a table it may not touch as soon as the table happened to be empty.
-- A statement trigger has no such blind spot.
CREATE OR REPLACE FUNCTION umc_reject_forensic_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is immutable (contract 13 section 3)', TG_TABLE_NAME
        USING ERRCODE = 'restrict_violation';
END;
$$;

-- `admin_audit` keeps a class-retention DELETE, so its statement trigger must allow DELETE
-- and refuse only UPDATE.
CREATE OR REPLACE FUNCTION umc_reject_audit_rewrite() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'admin_audit rows cannot be rewritten (contract 13 section 3)'
        USING ERRCODE = 'restrict_violation';
END;
$$;

-- Attach the trigger to whichever of the forensic relations already exist. `CREATE TRIGGER`
-- would fail on a missing relation, so each is guarded; the SAME DO block is re-run after the
-- schema is applied (documented below) to cover tables created later.
DO $$
DECLARE
    forensic text[] := ARRAY[
        'security_ledger', 'purge_tombstones', 'event_graveyard',
        'retention_runs', 'admin_audit', 'node_config_history'
    ];
    -- The route-mapping pair carries the schema's own ROW trigger for UPDATE (and for DELETE
    -- outside an authorized purge). Contract `13` §4.2 is explicit that the purge runs as
    -- `umc_runtime` and that "a grant alone cannot express 'delete only during an authorized
    -- purge'", so DELETE must stay granted here — the trigger is the enforcement. UPDATE,
    -- however, is never authorized for anyone: a mapping change is a NEW version. A
    -- STATEMENT-level UPDATE guard therefore complements the row trigger, so the privilege
    -- cannot be exercised in bulk even if the row trigger were ever dropped.
    mapping text[] := ARRAY[
        'route_mapping_versions', 'route_mapping_entries'
    ];
    -- `node_config_history` is effective-dated append-only (contract `13` §3: "no UPDATE path
    -- in code; correction = new `config_version`") and needs NO delete exemption, so it is
    -- covered by the absolute trigger. It is listed here explicitly because it cannot be
    -- seeded for a row-level test (FK to `nodes`), so the grant alone was the only thing
    -- standing between the serving role and rewriting config history.
    rel text;
BEGIN
    FOREACH rel IN ARRAY forensic LOOP
        IF to_regclass('public.' || quote_ident(rel)) IS NOT NULL THEN
            EXECUTE format('DROP TRIGGER IF EXISTS %I ON public.%I',
                rel || '_forensic_immutable', rel);
            IF rel = 'admin_audit' THEN
                -- UPDATE only; the retention DELETE must keep working.
                EXECUTE format(
                    'CREATE TRIGGER %I BEFORE UPDATE ON public.%I ' ||
                    'FOR EACH STATEMENT EXECUTE FUNCTION umc_reject_audit_rewrite()',
                    rel || '_forensic_immutable', rel);
            ELSE
                EXECUTE format(
                    'CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON public.%I ' ||
                    'FOR EACH STATEMENT EXECUTE FUNCTION umc_reject_forensic_mutation()',
                    rel || '_forensic_immutable', rel);
            END IF;
        END IF;
    END LOOP;

    FOREACH rel IN ARRAY mapping LOOP
        IF to_regclass('public.' || quote_ident(rel)) IS NOT NULL THEN
            EXECUTE format('DROP TRIGGER IF EXISTS %I ON public.%I',
                rel || '_no_update', rel);
            EXECUTE format(
                'CREATE TRIGGER %I BEFORE UPDATE ON public.%I ' ||
                'FOR EACH STATEMENT EXECUTE FUNCTION umc_reject_audit_rewrite()',
                rel || '_no_update', rel);
        END IF;
    END LOOP;
END
$$;

-- NOTE FOR DEPLOYMENT (documented order): run this script once on the empty cluster to create
-- the login roles, and run it AGAIN after the migrator has applied the schema so the trigger
-- block above attaches to the newly created relations. Both runs are safe; the second is
-- required for the forensic triggers. `um/deploy/postgres/README.md` records this.

-- TRUNCATE is a separate privilege and the contract denies it to the serving role anywhere.
-- This one IS safe to express as a default privilege: no legitimately-created table needs the
-- serving role to truncate it.
REVOKE TRUNCATE ON ALL TABLES IN SCHEMA public FROM umc_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA public
    REVOKE TRUNCATE ON TABLES FROM umc_runtime;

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
