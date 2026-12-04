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
--        -v umc_security_password="$PW_SECURITY" \
--        -v umc_migrator_password="$PW_MIGRATOR" \
--        -v umc_backup_password="$PW_BACKUP" \
--        -v umc_restore_password="$PW_RESTORE" \
--        -v umc_readonly_ops_password="$PW_READONLY" \
--        -v app_schema=public \
--        -f um/deploy/postgres/roles.sql
--
-- The passwords are NEVER in this file: they arrive as psql variables so the script can be
-- committed. `:"var"` is a quoted literal, so a password containing quotes is safe.
--
-- Idempotent: re-running only updates the password and re-asserts the attributes.
--
-- ---------------------------------------------------------------------------------------
-- E6.1: WHY THERE IS NO BLANKET DML GRANT IN THIS FILE ANY MORE
-- ---------------------------------------------------------------------------------------
-- This script used to grant `SELECT, INSERT, UPDATE, DELETE ON ALL TABLES` to
-- `umc_runtime`, plus `ALTER DEFAULT PRIVILEGES ... GRANT ... ON TABLES` so every table
-- the migrator created in future got the same four privileges. That is an UNBOUNDED grant:
-- it says nothing about which of those writes the serving credential must not perform.
--
-- It was demonstrated, not theorised. A credential holding only `umc_runtime` could create
-- a `purge_ops` row, create the matching `purge_confirmations` receipt with `consumed_at`
-- already set, walk the op to `finalizing`, and then DELETE another event's
-- `node_config_history` rows — because the forensic guard was asking the database for an
-- authorisation that the same credential could write.
--
-- Protecting the receipt alone would not have been enough. The same credential could rewrite
-- `umc_users.password_hash`, mint an `umc_sessions` row or add an `umc_user_event_scopes`
-- entry, and then obtain a GENUINE receipt through the product's own preview handshake.
--
-- The privileges are therefore no longer granted here. They are declared ONCE, per table
-- and per operation, in `um/internal/store/pg_grants.go`, and applied by the MIGRATOR:
-- migration 5 emits that matrix, and every later migration run re-applies it, so a table
-- added in future starts with NO privilege for either role until it is classified
-- (fail-closed, not fail-open). Keeping the list in Go means the SQL and the code that
-- depends on it cannot drift.
--
-- The deployment order is therefore:
--
--   1. this script, as superuser, on the cluster (roles + schema usage only)
--   2. the Center once with the MIGRATOR DSN — creates the schema AND applies the matrix
--   3. the Center as `umc_runtime` with `UM_CENTER_PG_SECURITY_DSN` as `umc_security`
--
-- Step 2 is not optional: until it runs, the two serving roles hold no table privileges at
-- all, and the Center fails closed rather than silently serving with whatever it inherited.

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
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'umc_security') THEN
        CREATE ROLE umc_security LOGIN;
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
-- E6.1: the privileged operations credential. It must NOT be delivered from the same place
-- as `umc_runtime_password` — the split is only a boundary if a reader of one is not a
-- reader of the other. systemd `LoadCredential=` or a mode-0600 file owned by the service
-- account are the two supported carriers; the Center reads the second one from
-- `UM_CENTER_PG_SECURITY_DSN`.
ALTER ROLE umc_security     PASSWORD :'umc_security_password';
ALTER ROLE umc_backup       PASSWORD :'umc_backup_password';
ALTER ROLE umc_restore      PASSWORD :'umc_restore_password';
-- `umc_readonly_ops` is a LOGIN role, so it needs a password too. Omitting it left the role
-- unauthenticated ("User has no password assigned") — the CI role-matrix gate caught that on
-- a fresh database, which is exactly why that gate now exists.
ALTER ROLE umc_readonly_ops PASSWORD :'umc_readonly_ops_password';

-- None of them may do more than the contract allows.
ALTER ROLE umc_migrator     NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE umc_runtime      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- `umc_security` is privileged in what it may WRITE, not in what it may ADMINISTER. It is
-- deliberately not a member of `umc_runtime` and `umc_runtime` is not a member of it: either
-- direction would let `SET ROLE` collapse the boundary back into one credential.
ALTER ROLE umc_security     NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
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

REVOKE ALL ON SCHEMA :"app_schema" FROM PUBLIC;
GRANT USAGE ON SCHEMA :"app_schema" TO umc_runtime;
GRANT USAGE ON SCHEMA :"app_schema" TO umc_security;
GRANT USAGE ON SCHEMA :"app_schema" TO umc_readonly_ops;
-- umc_migrator owns it, so it needs no explicit grant.

-- ---------------------------------------------------------------- table privileges
-- Intentionally EMPTY. See the header: the per-table, per-operation matrix lives in
-- `um/internal/store/pg_grants.go` and is applied by the migrator (migration 5, re-applied
-- after every later migration). Anything granted here would be a second, drifting source of
-- truth — and the failure mode of the old blanket grant was precisely that it granted
-- without ever asking whether the grant was safe.

-- The one thing this script must still UNDO on an existing cluster is the old future-table
-- default grant. `ALTER DEFAULT PRIVILEGES ... ON TABLES` has no per-table form, so a deny
-- here means "no privileges on tables created later", which is the fail-closed default the
-- matrix wants: a new table gets nothing until it is classified.
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA :"app_schema"
    REVOKE ALL ON TABLES FROM umc_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA :"app_schema"
    REVOKE ALL ON TABLES FROM umc_security;
-- Sequences are not granted either: every generated key in the schema is a
-- `GENERATED ... AS IDENTITY` column, whose sequence is used with the TABLE owner's
-- privileges, so no role needs USAGE on it. This is verified by the role-matrix gate rather
-- than assumed.
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA :"app_schema"
    REVOKE ALL ON SEQUENCES FROM umc_runtime;

-- Contract `13` forbids UNLOGGED relations in contract state, and a TEMP table is
-- unlogged by construction. Neither serving role has a legitimate need for TEMP relations,
-- so the privilege is removed outright rather than merely left unused.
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

-- Contract `13` §4.4(1) and §3: no role may TRUNCATE a contract table. A role that can
-- TRUNCATE can erase a forensic table without ever touching a row-level guard, so this is
-- the one privilege whose absence is load-bearing on its own.
--
-- TRUNCATE is a separate privilege from DML and this one IS safe to express as a default
-- privilege: no legitimately-created table needs either serving role to truncate it. (The
-- earlier catastrophic use of a default privilege in this script was a DML deny, which
-- cannot be expressed per table; TRUNCATE has no per-table exceptions to preserve.)
REVOKE TRUNCATE ON ALL TABLES IN SCHEMA :"app_schema" FROM umc_runtime;
REVOKE TRUNCATE ON ALL TABLES IN SCHEMA :"app_schema" FROM umc_security;
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA :"app_schema"
    REVOKE TRUNCATE ON TABLES FROM umc_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE umc_migrator IN SCHEMA :"app_schema"
    REVOKE TRUNCATE ON TABLES FROM umc_security;

-- Neither serving role may read server files or become another role. `SET ROLE` is the
-- specific escalation this blocks: without membership, `umc_runtime` cannot assume
-- `umc_security` even though it knows the name.
REVOKE pg_read_all_settings, pg_read_all_stats, pg_read_server_files,
       pg_write_server_files, pg_execute_server_program FROM umc_runtime;
REVOKE pg_read_all_settings, pg_read_all_stats, pg_read_server_files,
       pg_write_server_files, pg_execute_server_program FROM umc_security;

-- Forensic immutability is NOT installed here.
--
-- A trigger in this script can only attach to relations that already exist, and the
-- documented bootstrap order runs this script on an EMPTY database — so a trigger block here
-- attaches nothing and the forensic set stays fully mutable by whichever role holds DML
-- until the script is run a second time. An independent review reproduced exactly that:
-- after one documented run, all six forensic tables still reported `upd=true del=true` and
-- `UPDATE admin_audit` succeeded as the runtime role.
--
-- The enforcement therefore lives in `um/internal/store/schema_postgres.sql`, which the
-- migrator applies when it creates the relations: ONE documented deploy is then sufficient.
-- See that file for the trigger set and the per-table exceptions (retention prunes
-- `retention_runs`/`purge_tombstones`, the event purge deletes `node_config_history`, and the
-- class-retention rule deletes old `admin_audit` rows — every exception mirrors shipped code).

-- ---------------------------------------------------------------- backup / restore
-- `umc_backup` runs pg_basebackup: it must NOT hold DML on contract tables.
REVOKE ALL ON ALL TABLES IN SCHEMA :"app_schema" FROM umc_backup;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA :"app_schema" FROM umc_backup;
REVOKE USAGE ON SCHEMA :"app_schema" FROM umc_backup;

-- `umc_restore` works only inside a quarantine target. It gets NOTHING on the production
-- schema; a quarantine cluster provisions it separately.
REVOKE ALL ON ALL TABLES IN SCHEMA :"app_schema" FROM umc_restore;
REVOKE USAGE ON SCHEMA :"app_schema" FROM umc_restore;

-- `umc_readonly_ops` reads allowlisted health views only, never contract tables.
REVOKE ALL ON ALL TABLES IN SCHEMA :"app_schema" FROM umc_readonly_ops;
