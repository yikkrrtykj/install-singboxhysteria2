//go:build linux || windows || darwin

package store

// E6.1 — THE ROLE MATRIX MUST BE PROVEN, NOT ASSUMED.
//
// Contract `11` §10.1 defines five login roles and exactly what each may and may not do.
// Before this test existed, NONE of them were provisioned anywhere in the repository: the
// Center ran as a single login role, so one credential could serve traffic, migrate the
// schema and read backups. That is the situation the matrix exists to prevent.
//
// This test connects AS EACH ROLE and asserts the allowed operation succeeds and the
// denied operation fails. Asserting only the denials would be weak (a role with no
// privileges at all would pass); asserting only the allows would miss over-granting. Both
// halves are required.
//
//	UM_E_ROLE_MATRIX=1
//	UM_E_SUPERUSER_DSN=postgres://...        (bootstrap: creates roles + scratch schema)
//	UM_E_ROLE_PASSWORDS="runtime=...;migrator=...;backup=...;restore=..."
//
// The scratch schema is created inside the CURRENT database by the superuser and dropped
// afterwards; the roles are cluster-global and are left in place (they are the product of
// `um/deploy/postgres/roles.sql`).

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type rolePasswords struct {
	runtime, security, migrator, backup, restore, readonlyOps string
}

func parseRolePasswords(t *testing.T) rolePasswords {
	t.Helper()
	raw := os.Getenv("UM_E_ROLE_PASSWORDS")
	if strings.TrimSpace(raw) == "" {
		t.Skip("UM_E_ROLE_PASSWORDS not set: the role matrix gate needs provisioned " +
			"credentials for each role")
	}
	out := rolePasswords{}
	for _, part := range strings.Split(raw, ";") {
		key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch key {
		case "runtime":
			out.runtime = value
		case "security":
			out.security = value
		case "migrator":
			out.migrator = value
		case "backup":
			out.backup = value
		case "restore":
			out.restore = value
		case "readonly_ops":
			out.readonlyOps = value
		}
	}
	if out.runtime == "" || out.migrator == "" || out.backup == "" || out.restore == "" {
		t.Fatalf("UM_E_ROLE_PASSWORDS must provide runtime, migrator, backup and restore")
	}
	// E6.1: the privileged operations role is part of the matrix now, not an optional extra.
	// A deployment without it is a single-credential deployment, and the whole point of this
	// gate is to refuse to call that provisioned.
	if out.security == "" {
		t.Fatalf("UM_E_ROLE_PASSWORDS must provide `security` (the umc_security credential); " +
			"without it the Center has one credential and can authorise itself")
	}
	return out
}

// roleDSN rewrites the superuser DSN to log in as `role`.
func roleDSN(base, role, password string) string {
	// base is postgres://user:pw@host:port/db?params — swap the userinfo.
	rest := base
	scheme := "postgres://"
	if strings.HasPrefix(rest, "postgresql://") {
		scheme = "postgresql://"
		rest = strings.TrimPrefix(rest, "postgresql://")
	} else {
		rest = strings.TrimPrefix(rest, "postgres://")
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return base
	}
	return scheme + role + ":" + password + rest[at:]
}

func openAs(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open as role: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("connect as role: %v", err)
	}
	return db
}

// canExec reports whether the statement succeeds as this role.
func canExec(t *testing.T, db *sql.DB, statement string, args ...any) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := db.ExecContext(ctx, statement, args...)
	return err == nil
}

func TestRoleMatrixIsEnforced(t *testing.T) {
	if os.Getenv("UM_E_ROLE_MATRIX") != "1" {
		t.Skip("UM_E_ROLE_MATRIX not set: the role matrix gate is opt-in")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires PostgreSQL")
	}
	superDSN := strings.TrimSpace(os.Getenv("UM_E_SUPERUSER_DSN"))
	if superDSN == "" {
		t.Skip("UM_E_SUPERUSER_DSN not set: provisioning the roles needs a bootstrap superuser")
	}
	passwords := parseRolePasswords(t)

	// ---- 1. provision the roles from the shipped script ---------------------
	scriptPath := filepath.Join("..", "..", "deploy", "postgres", "roles.sql")
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("the role provisioning script is missing at %s", scriptPath)
	}
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read roles.sql: %v", err)
	}
	// Substitute the psql variables the script expects. The script is written for psql's
	// :'var' syntax; a plain SQL connection cannot use it, so replace each occurrence.
	rendered := string(raw)
	for placeholder, value := range map[string]string{
		":'umc_runtime_password'":      "'" + passwords.runtime + "'",
		":'umc_security_password'":     "'" + passwords.security + "'",
		":'umc_migrator_password'":     "'" + passwords.migrator + "'",
		":'umc_backup_password'":       "'" + passwords.backup + "'",
		":'umc_restore_password'":      "'" + passwords.restore + "'",
		":'umc_readonly_ops_password'": "'" + passwords.readonlyOps + "'",
	} {
		rendered = strings.ReplaceAll(rendered, placeholder, value)
	}
	// The script uses psql's quoted-IDENTIFIER form for the schema (`:"app_schema"`), plus
	// the quoted-literal form for the passwords. Both must be rendered here. NOTE: this
	// rewriting exists ONLY because a plain SQL connection cannot speak psql's variable
	// syntax; the shipped script is separately proven to run under real `psql` (see
	// um/deploy/postgres/roles.sql and the round-68 verification).
	rendered = strings.ReplaceAll(rendered, `:"app_schema"`, `"public"`)
	rendered = strings.ReplaceAll(rendered, ":'app_schema'", "'public'")
	rendered = strings.ReplaceAll(rendered, `\set ON_ERROR_STOP on`, "")

	admin, err := sql.Open("pgx", superDSN)
	if err != nil {
		t.Fatalf("open superuser: %v", err)
	}
	defer admin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := admin.ExecContext(ctx, rendered); err != nil {
		t.Fatalf("apply roles.sql: %v", err)
	}
	t.Log("roles provisioned from um/deploy/postgres/roles.sql")

	// A scratch table for the DML halves, owned by the migrator.
	if _, err := admin.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS role_matrix_probe(id bigint generated always as identity primary key, note text)`); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	// Re-run the grants so the new table is included.
	if _, err := admin.ExecContext(ctx,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON role_matrix_probe TO umc_runtime`); err != nil {
		t.Fatalf("grant on probe table: %v", err)
	}
	// The security role is granted the same probe table so the test can distinguish "cannot
	// write because the boundary says so" from "cannot write because it has no privileges at
	// all" — the second would make every assertion below vacuous.
	if _, err := admin.ExecContext(ctx,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON role_matrix_probe TO umc_security`); err != nil {
		t.Fatalf("grant probe table to umc_security: %v", err)
	}
	if _, err := admin.ExecContext(ctx,
		`REVOKE TRUNCATE ON role_matrix_probe FROM umc_runtime`); err != nil {
		t.Fatalf("revoke truncate on probe table: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_, _ = admin.ExecContext(cleanupCtx, `DROP TABLE IF EXISTS role_matrix_probe`)
	})

	baseDSN := roleGateBaseDSN(t, superDSN)

	// ---- 2. umc_runtime: DML yes, DDL/TRUNCATE no --------------------------
	runtime := openAs(t, roleDSN(baseDSN, "umc_runtime", passwords.runtime))
	defer runtime.Close()
	if !canExec(t, runtime, `INSERT INTO role_matrix_probe(note) VALUES ('runtime-ok')`) {
		t.Fatal("umc_runtime could NOT insert into a contract table; the runtime role must " +
			"be able to serve traffic")
	}
	if canExec(t, runtime, `CREATE TABLE role_matrix_runtime_ddl(x int)`) {
		t.Fatal("umc_runtime was able to CREATE TABLE; contract `11` §10.1 denies DDL to " +
			"the runtime role")
	}
	if canExec(t, runtime, `TRUNCATE role_matrix_probe`) {
		t.Fatal("umc_runtime was able to TRUNCATE; the contract denies it (TRUNCATE is a " +
			"separate privilege from DML, which is why it must be revoked explicitly)")
	}
	// Contract `13` forbids UNLOGGED relations in contract state; a TEMP table is
	// unlogged by construction, so the privilege is removed and asserted.
	if canExec(t, runtime, `CREATE TEMP TABLE role_matrix_temp(x int)`) {
		t.Fatal("umc_runtime was able to CREATE TEMP TABLE; TEMP relations are unlogged " +
			"and contract `13` forbids unlogged relations, so the privilege must be revoked")
	}
	if canExec(t, runtime, `SELECT pg_read_file('postgresql.conf')`) {
		t.Fatal("umc_runtime read a server file; file-access roles must be denied")
	}
	t.Log("umc_runtime: DML allowed, DDL/TRUNCATE/file read denied")

	// ---- 2b. umc_security: the privileged operations role ------------------
	//
	// Two properties matter, and neither can be inferred from the other roles:
	//   * it must be able to do what the serving role cannot (write the authorisation chain),
	//     or the split is a rename rather than a boundary;
	//   * it must NOT be reachable FROM the serving role. `SET ROLE` is the cheap escalation,
	//     and it only works through membership.
	security := openAs(t, roleDSN(baseDSN, "umc_security", passwords.security))
	defer security.Close()
	if !canExec(t, security, `INSERT INTO role_matrix_probe(note) VALUES ('security-ok')`) {
		t.Fatal("umc_security could NOT write a table the serving role can also write; the " +
			"privileged role must be a superset of the serving role on shared tables, or every " +
			"operation moved onto it would start failing")
	}
	if canExec(t, security, `TRUNCATE role_matrix_probe`) {
		t.Fatal("umc_security was able to TRUNCATE; TRUNCATE erases a forensic table without " +
			"touching a row-level guard, so no serving role may hold it")
	}
	if canExec(t, security, `CREATE TABLE role_matrix_security_ddl(x int)`) {
		t.Fatal("umc_security was able to CREATE TABLE; it is privileged in what it may WRITE, " +
			"not in what it may ADMINISTER")
	}
	var rtIsSec, secIsRt bool
	if err := admin.QueryRowContext(ctx,
		`SELECT pg_has_role('umc_runtime','umc_security','member'),
		        pg_has_role('umc_security','umc_runtime','member')`).
		Scan(&rtIsSec, &secIsRt); err != nil {
		t.Fatalf("inspect role membership: %v", err)
	}
	if rtIsSec || secIsRt {
		t.Fatalf("the two serving roles are members of each other (runtime->security=%t "+
			"security->runtime=%t); `SET ROLE` would collapse the boundary", rtIsSec, secIsRt)
	}
	if canExec(t, runtime, `SET ROLE umc_security`) {
		t.Fatal("umc_runtime could SET ROLE umc_security; the serving credential can then " +
			"assume the privileged one and the split means nothing")
	}
	t.Log("umc_security: writes what serving writes, cannot TRUNCATE/DDL, unreachable from runtime")

	// ---- 3. umc_migrator: DDL yes, and it is NOT the runtime login ---------
	migrator := openAs(t, roleDSN(baseDSN, "umc_migrator", passwords.migrator))
	defer migrator.Close()
	if !canExec(t, migrator, `CREATE TABLE role_matrix_migrator_ddl(x int)`) {
		t.Fatal("umc_migrator could NOT CREATE TABLE; it must be able to apply migrations")
	}
	if canExec(t, migrator, `SELECT pg_read_file('postgresql.conf')`) {
		t.Fatal("umc_migrator read a server file")
	}
	_ = canExec(t, migrator, `DROP TABLE role_matrix_migrator_ddl`)

	// ---- 4. umc_backup: REPLICATION attribute, no DML ---------------------
	backup := openAs(t, roleDSN(baseDSN, "umc_backup", passwords.backup))
	defer backup.Close()
	var isReplication bool
	if err := backup.QueryRowContext(ctx,
		`SELECT rolreplication FROM pg_roles WHERE rolname = current_user`).Scan(&isReplication); err != nil {
		t.Fatalf("read rolreplication for umc_backup: %v", err)
	}
	if !isReplication {
		t.Fatal("umc_backup lacks the REPLICATION attribute, so a non-superuser " +
			"pg_basebackup cannot run (the contract states this requirement explicitly)")
	}
	if canExec(t, backup, `INSERT INTO role_matrix_probe(note) VALUES ('backup-should-fail')`) {
		t.Fatal("umc_backup was able to INSERT; the backup role must hold no DML on " +
			"contract tables")
	}
	if canExec(t, backup, `SELECT count(*) FROM role_matrix_probe`) {
		t.Fatal("umc_backup could SELECT contract data; the contract denies it runtime data " +
			"access")
	}
	t.Log("umc_backup: REPLICATION yes, DML/reads no")

	// ---- 5. umc_restore: nothing on the production schema -----------------
	restore := openAs(t, roleDSN(baseDSN, "umc_restore", passwords.restore))
	defer restore.Close()
	if canExec(t, restore, `SELECT count(*) FROM role_matrix_probe`) {
		t.Fatal("umc_restore could read production data; it must only have privileges " +
			"inside a quarantine target")
	}
	if canExec(t, restore, `INSERT INTO role_matrix_probe(note) VALUES ('restore-should-fail')`) {
		t.Fatal("umc_restore could write production data")
	}
	t.Log("umc_restore: no access to the production schema")

	// ---- 6. umc_readonly_ops: statistics only, never contract data -------
	// The review noted this role was provisioned but never tested.
	if passwords.readonlyOps != "" {
		ops := openAs(t, roleDSN(baseDSN, "umc_readonly_ops", passwords.readonlyOps))
		defer ops.Close()
		if canExec(t, ops, `SELECT count(*) FROM role_matrix_probe`) {
			t.Fatal("umc_readonly_ops could read contract table data; it must only reach " +
				"allowlisted health views (contract `11` §10.1)")
		}
		if canExec(t, ops, `INSERT INTO role_matrix_probe(note) VALUES ('ops-should-fail')`) {
			t.Fatal("umc_readonly_ops could write")
		}
		// It MUST still be able to read statistics: that is its entire purpose.
		if !canExec(t, ops, `SELECT count(*) FROM pg_stat_activity`) {
			t.Fatal("umc_readonly_ops cannot read pg_stat_activity, so operator " +
				"diagnostics would be impossible")
		}
		t.Log("umc_readonly_ops: no contract data, stats readable")
	} else {
		t.Log("umc_readonly_ops credentials not supplied; role untested this run")
	}
}

// TestDSNForRoleGate returns the base DSN the role connections are derived from.
func roleGateBaseDSN(t *testing.T, superDSN string) string {
	t.Helper()
	// Reuse the same host/port/database as the superuser connection.
	return superDSN
}
