//go:build linux || windows || darwin

package store

// E6.1 — THE EXPLICIT PRIVILEGE MATRIX.
//
// WHY THIS FILE EXISTS
// --------------------
// `roles.sql` used to grant the serving role `SELECT, INSERT, UPDATE, DELETE ON ALL TABLES`
// plus `ALTER DEFAULT PRIVILEGES ... GRANT ... ON TABLES`. That is an UNBOUNDED grant: it
// covers every table that exists and every table the migrator will ever create, and it says
// nothing about which of those writes an attacker holding the serving credential must not be
// able to perform.
//
// The consequence was demonstrated, not theorised. A credential holding only `umc_runtime`
// could:
//
//	INSERT INTO purge_ops(... state='purging' ...);
//	INSERT INTO purge_confirmations(... consumed_at=2, consumed_by_op_id=<that op>);
//	UPDATE purge_ops SET state='mapping';  UPDATE purge_ops SET state='finalizing';
//	DELETE FROM node_config_history WHERE event_id = '<any event>';   -- succeeded
//
// i.e. it could MANUFACTURE the authorisation the forensic guards were asking for, because
// every fact those guards consult was writable by the same credential that was being
// authorised. Protecting `purge_confirmations` alone would not have been enough either: the
// same credential could rewrite `umc_users.password_hash` or `umc_users.role`, mint an
// `umc_sessions` row, or add an `umc_user_event_scopes` entry — and then obtain a GENUINE
// receipt through the product's own preview handshake. The authorisation chain has to be
// closed end to end, or the forgery just moves one link earlier.
//
// THE MODEL
// ---------
// Two login roles, two pools, one database:
//
//	umc_runtime   serving: ingest, reads, telemetry writes, retention of telemetry.
//	umc_security  the privileged operations role: authentication, session state, purge
//	              authorisation and execution, and the pruning of forensic records.
//
// The Center holds BOTH credentials, so every legitimate flow keeps working unchanged. The
// boundary is what a credential can do ON ITS OWN: `umc_runtime` cannot write a single row of
// the authorisation chain, so a stolen serving credential cannot authorise anything. The
// security credential is deliberately kept somewhere the serving credential is not (a systemd
// credential or a protected file), which is the property that makes the split real rather
// than cosmetic.
//
// WHAT THIS DOES NOT CLAIM
// ------------------------
// It does not defend against an attacker who controls the whole Center process or the host:
// that process holds both credentials by construction, and pretending otherwise would be a
// false claim. It defends the case the Owner named: a leaked `umc_runtime` credential.
//
// TWO DELIBERATE, BOUNDED RESIDUALS
// ---------------------------------
//  1. `umc_runtime` keeps INSERT on `security_ledger` and `admin_audit`. Ingest appends facts
//     and audit rows INSIDE its own transaction, and the durable-ACK ordering requires the
//     ledger fsync to happen before that commit — so the append cannot be moved to another
//     pool without breaking atomicity. Appending a fact is not authorising anything: UPDATE
//     and DELETE stay denied, and the INDEPENDENT ledger remains the authority across a
//     restore, so a forged in-database mirror row is not believed by the restore gate.
//  2. Retention runs as the security role because it prunes `purge_confirmations`,
//     `purge_tombstones` and `admin_audit`; it is the authorised deletion engine, not a
//     serving path.
//
// HOW THE MATRIX STAYS TRUE
// -------------------------
// The matrix below is the SINGLE source of truth. Migration 5 emits it as SQL, so a fresh
// install and an upgrade converge on the same privileges, and the migration is re-applied
// after any future version so a newly added table cannot silently keep the old blanket
// grant — it gets nothing until it is added here, which is fail-closed.
//
// `TestGrantMatrixCoversEveryTable` fails if the schema contains a table this file does not
// classify, so a new table cannot be forgotten. `TestGrantMatrixIsApplied` compares the live
// catalogue against the matrix, so the SQL and the Go list cannot drift.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"sort"
	"strings"
)

// grantTable is one relation and the privileges each role holds on it.
//
// An empty slice means NO privilege at all: the role may not even SELECT. That is the right
// default for the authorisation chain, where reading a password hash or a session row is
// itself the first half of an attack.
type grantTable struct {
	Table string
	// Runtime is what the serving role may do.
	Runtime []string
	// Security is what the privileged operations role may do.
	Security []string
	// Note records WHY the split falls where it does, for the table that needs it.
	Note string
}

// Privilege shorthands. Written as SQL keywords because they are emitted verbatim.
var (
	pSelect = "SELECT"
	pInsert = "INSERT"
	pUpdate = "UPDATE"
	pDelete = "DELETE"

	// crud is the full serving set, used only for tables that carry no authorisation weight.
	crud = []string{pSelect, pInsert, pUpdate, pDelete}
	// readWrite is read + insert + update: append/refresh tables that are never deleted by
	// the serving path (the purge deletes them as the security role).
	readWrite = []string{pSelect, pInsert, pUpdate}
	// appendOnly is read + insert: rows are facts, and nothing rewrites them.
	appendOnly = []string{pSelect, pInsert}
	// readOnly is exactly that.
	readOnly = []string{pSelect}
	// noAccess is the closed default.
	noAccess = []string(nil)
)

// grantMatrix classifies EVERY table in the PostgreSQL schema. The order is alphabetical so a
// reader can diff it against the schema listing directly.
//
// The dividing line is: can a write to this table, on its own, manufacture or extend an
// authorisation? If yes, the serving role gets nothing.
var grantMatrix = []grantTable{
	// ---- schema bookkeeping -------------------------------------------------------------
	{Table: "pg_schema_migrations", Runtime: readOnly, Security: readOnly,
		Note: "the serving role reads the version; only the migrator writes it (as owner)"},

	// ---- audit and ledger ---------------------------------------------------------------
	{Table: "admin_audit", Runtime: []string{pSelect, pInsert}, Security: []string{pSelect, pInsert, pDelete},
		Note: "ingest appends audit rows in its own transaction; the 180-day retention DELETE " +
			"runs on the security pool (RunRetentionB2PolicyB opens s.sec()), and UPDATE is " +
			"refused outright by the trigger for every role. An earlier revision granted " +
			"DELETE to the serving role as well, which contradicted the forensic contract's " +
			"\"UPDATE and DELETE stay denied\" and let a leaked serving credential erase the " +
			"audit trail that makes a purge reviewable"},
	{Table: "security_ledger", Runtime: appendOnly, Security: appendOnly,
		Note: "append-only for both: ingest writes the in-database mirror inside its own " +
			"transaction, and UPDATE/DELETE are denied to every role by grant AND trigger"},

	// ---- the authorisation chain: the serving role gets NOTHING --------------------------
	{Table: "umc_users", Runtime: noAccess, Security: []string{pSelect, pInsert, pUpdate},
		Note: "password_hash, role, auth_epoch and the TOTP state live here; a serving " +
			"credential that could write this table could simply become an administrator"},
	{Table: "umc_sessions", Runtime: noAccess, Security: crud,
		Note: "a forged session IS a forged identity; nothing on the serving path reads it"},
	{Table: "umc_preauth", Runtime: noAccess, Security: crud,
		Note: "pre-authentication tokens and their CSRF binding"},
	{Table: "umc_recovery_codes", Runtime: noAccess, Security: crud,
		Note: "a recovery code is a password reset"},
	{Table: "umc_totp_counters", Runtime: noAccess, Security: []string{pSelect, pInsert, pDelete},
		Note: "the TOTP replay high-water; rewriting it re-arms a used code"},
	{Table: "umc_user_event_scopes", Runtime: noAccess, Security: crud,
		Note: "scope is authorisation; the purge deletes it as the security role"},
	{Table: "umc_meta", Runtime: noAccess, Security: []string{pSelect, pInsert, pUpdate},
		Note: "master-key ciphertext; only the auth path touches it"},

	// ---- purge authorisation ------------------------------------------------------------
	{Table: "purge_confirmations", Runtime: readOnly, Security: crud,
		Note: "THE RECEIPT. Readable by the serving role because the guards must evaluate " +
			"it, writable only by the security role: this is the row the whole forgery " +
			"needed and can no longer create"},
	{Table: "purge_ops", Runtime: readOnly, Security: crud,
		Note: "the purge state the guards trust; the engine runs as the security role"},
	{Table: "purge_tombstones", Runtime: readOnly, Security: crud,
		Note: "the permanent record of a purge; retention prunes it as the security role"},
	{Table: "event_graveyard", Runtime: readOnly, Security: appendOnly,
		Note: "permanent identity isolation: inserted once, never rewritten or deleted"},

	// ---- event lifecycle ----------------------------------------------------------------
	{Table: "event_catalog", Runtime: readOnly, Security: crud,
		Note: "lifecycle state drives the retention decision; a serving credential that " +
			"could archive or un-archive an event could steer when its data is deleted"},

	// ---- forensic records ---------------------------------------------------------------
	{Table: "node_config_history", Runtime: appendOnly, Security: []string{pSelect, pInsert, pDelete},
		Note: "config versions are appended by the serving path and deleted ONLY by an " +
			"authorised purge, which runs as the security role"},
	{Table: "route_mapping_entries", Runtime: appendOnly, Security: []string{pSelect, pInsert, pDelete},
		Note: "same shape: a mapping is appended, never updated, and deleted by the purge"},
	{Table: "route_mapping_versions", Runtime: appendOnly, Security: []string{pSelect, pInsert, pDelete},
		Note: "same shape as route_mapping_entries"},

	// ---- serving data -------------------------------------------------------------------
	{Table: "nodes", Runtime: readWrite, Security: readWrite},
	{Table: "node_keys", Runtime: readWrite, Security: readWrite},
	{Table: "key_rotations", Runtime: readWrite, Security: readWrite},
	{Table: "enroll_tokens", Runtime: crud, Security: crud},
	{Table: "node_boot", Runtime: readWrite, Security: readWrite},
	// The dedupe and activity tables are APPENDED by the serving path and PRUNED by retention.
	// The pruning is a DELETE, and it runs on the security pool, so the security role needs
	// DELETE while the serving role does not: a serving credential that could delete here could
	// erase the dedupe evidence that makes replay detection work.
	{Table: "boot_registry", Runtime: readWrite, Security: crud,
		Note: "retention keeps the last 8 generations per node"},
	{Table: "seq_dedupe", Runtime: appendOnly, Security: []string{pSelect, pInsert, pDelete},
		Note: "ingest appends; retention prunes old generations as the security role"},
	{Table: "nonce_dedupe", Runtime: appendOnly, Security: []string{pSelect, pInsert, pDelete},
		Note: "same shape: appended by ingest, pruned by the retention sweep"},
	{Table: "node_configs", Runtime: crud, Security: crud},
	{Table: "node_latest", Runtime: crud, Security: crud},
	{Table: "aliases", Runtime: crud, Security: crud},
	{Table: "report_activity", Runtime: readWrite, Security: crud,
		Note: "appended by ingest, pruned by retention"},
	{Table: "report_dedupe", Runtime: readWrite, Security: crud,
		Note: "appended by ingest, pruned by retention"},

	// ---- telemetry (partitioned parents) -----------------------------------------------
	// Only ONE of these tables is upserted by the serving path: `traffic_observation_buckets`
	// is written with `INSERT ... ON CONFLICT DO UPDATE` (b2_traffic.go), which needs UPDATE
	// on the named table as well as INSERT, and a fresh PG matrix without it refused the
	// Center's rev-7 ingest with `permission denied` (found by the Checkpoint C qualification
	// on real PostgreSQL; SQLite ignores the distinction).
	//
	// The other six are INSERT-only for the serving role: `snapshots` and
	// `traffic_observation_reports` use `ON CONFLICT ... DO NOTHING`, and
	// `report_metrics` / `report_event_reports` / `report_events` / `traffic_observations`
	// are plain INSERTs. Granting them UPDATE would widen the serving credential past what
	// any shipped statement needs, so they keep SELECT/INSERT/DELETE — DELETE stays because
	// retention prunes them.
	//
	// The security role holds the same set plus UPDATE on the one upserted table, so it stays
	// a superset of the serving role on every table it shares (the invariant
	// `TestGrantMatrixRolesAreNotInterchangeable` pins). The only telemetry UPDATE that is not
	// a serving statement is migration 2's `UPDATE traffic_observations SET collected_at`,
	// which runs as the migrator/owner, not as either login role.
	{Table: "snapshots", Runtime: []string{pSelect, pInsert, pDelete}, Security: []string{pSelect, pInsert, pDelete}},
	{Table: "report_events", Runtime: []string{pSelect, pInsert, pDelete}, Security: []string{pSelect, pInsert, pDelete}},
	{Table: "report_metrics", Runtime: []string{pSelect, pInsert, pDelete}, Security: []string{pSelect, pInsert, pDelete}},
	{Table: "report_event_reports", Runtime: []string{pSelect, pInsert, pDelete}, Security: []string{pSelect, pInsert, pDelete}},
	{Table: "traffic_observations", Runtime: []string{pSelect, pInsert, pDelete}, Security: []string{pSelect, pInsert, pDelete}},
	{Table: "traffic_observation_reports", Runtime: []string{pSelect, pInsert, pDelete}, Security: []string{pSelect, pInsert, pDelete}},
	{Table: "traffic_observation_buckets", Runtime: []string{pSelect, pInsert, pUpdate, pDelete}, Security: []string{pSelect, pInsert, pUpdate, pDelete}},

	// ---- maintenance state --------------------------------------------------------------
	{Table: "capacity_state", Runtime: []string{pSelect, pUpdate}, Security: []string{pSelect, pUpdate}},
	{Table: "retention_state", Runtime: []string{pSelect, pUpdate}, Security: []string{pSelect, pUpdate}},
	{Table: "retention_runs", Runtime: []string{pSelect, pInsert}, Security: []string{pSelect, pInsert, pDelete},
		Note: "the sweep writes its own run record and prunes it as the security role; the " +
			"serving path only appends (partition drops record their own run), so the serving " +
			"credential has no reason to hold DELETE on the record of what retention did"},
	{Table: "security_replay_state", Runtime: readOnly, Security: []string{pSelect, pInsert, pUpdate},
		Note: "the restore-time replay high-water; a serving credential that could raise it " +
			"could make replay skip the facts a restore has to reconcile"},
}

// grantRoles are the two login roles the matrix speaks about, in the order the SQL emits.
var grantRoles = []struct {
	Name  string
	Field func(grantTable) []string
}{
	{Name: "umc_runtime", Field: func(t grantTable) []string { return t.Runtime }},
	{Name: "umc_security", Field: func(t grantTable) []string { return t.Security }},
}

// GrantMatrixTables returns the classified table names, sorted.
func GrantMatrixTables() []string {
	out := make([]string, 0, len(grantMatrix))
	for _, t := range grantMatrix {
		out = append(out, t.Table)
	}
	sort.Strings(out)
	return out
}

// GrantMatrixPrivileges reports what one role may do on one table. Used by the test that
// compares the live catalogue against the matrix, and by the System page's self-description.
func GrantMatrixPrivileges(role, table string) []string {
	for _, t := range grantMatrix {
		if t.Table != table {
			continue
		}
		for _, r := range grantRoles {
			if r.Name == role {
				return append([]string(nil), r.Field(t)...)
			}
		}
	}
	return nil
}

// grantMatrixSQL renders the matrix as the statements that make the database match it.
//
// Every table is REVOKEd first and then granted exactly the matrix's set. Revoking first is
// what makes this converge from an over-granted database: an upgrade from the old blanket
// grant has to REMOVE privileges, and `GRANT` alone can never do that. It is also what makes
// the statement list idempotent, so re-applying it after every migration is safe.
func grantMatrixSQL() []string { return grantMatrixSQLFor(nil) }

// grantMatrixSQLFor renders the matrix for a SUBSET of tables; nil means every table.
//
// The subset exists because `REVOKE` may only be issued by the table's owner. The migration
// path renders the full list (it runs as the owner, immediately after creating every table),
// but the re-apply that follows every migration can be executed by a role that owns nothing —
// a Center started as `umc_runtime`, or an operator running the matrix from the wrong login.
// PostgreSQL answers such a statement with 42501 and the run aborts at the first table, which
// is how a database whose grants were already correct failed to start.
func grantMatrixSQLFor(only map[string]bool) []string {
	var out []string
	for _, t := range grantMatrix {
		if only != nil && !only[t.Table] {
			continue
		}
		for _, r := range grantRoles {
			privs := r.Field(t)
			// REVOKE ALL first: converge from whatever was there before, including the old
			// `GRANT ... ON ALL TABLES` that this matrix replaces.
			out = append(out, fmt.Sprintf("REVOKE ALL ON TABLE %s FROM %s", t.Table, r.Name))
			if len(privs) == 0 {
				continue
			}
			out = append(out, fmt.Sprintf("GRANT %s ON TABLE %s TO %s",
				strings.Join(privs, ", "), t.Table, r.Name))
		}
	}
	// TRUNCATE is not in any list above, so the per-table `REVOKE ALL` has already removed it
	// from every CLASSIFIED table. The schema-wide sweep that covers unclassified tables lives
	// in `applyGrantMatrix`, because it needs the schema name resolved against a live
	// connection and this function must stay a pure renderer — migration 5 emits its output
	// verbatim, with no database handle available.
	return out
}

// SecurityRoleName is the privileged operations role. Exported so the Center can name it in
// its startup diagnostics and the deployment docs can refer to one constant.
const SecurityRoleName = "umc_security"

// ServingRoleName is the role the Center serves as. It is named here because the startup
// check in `verifyRoleSeparation` has to recognise it: a database provisioned with the
// matrix has this role, and a Center connecting as it without a security pool is a
// misconfiguration, not a single-role deployment.
const ServingRoleName = "umc_runtime"

// SecurityDSNEnv names the environment variable that carries the security pool's credential.
//
// The value is a full DSN, and the deployment contract requires it to be delivered from a
// systemd credential or a protected file — NOT from the same place as the serving DSN. The
// split is only a boundary if the two credentials are not readable together.
const SecurityDSNEnv = "UM_CENTER_PG_SECURITY_DSN"

// roleMatrixPresence reports whether the two serving roles exist.
//
// Provisioning is all-or-nothing. If neither role exists this is a single-role database
// (a developer cluster, a lab that has not run roles.sql, or the SQLite-compat test path),
// and there is nothing to grant to. If exactly ONE exists the deployment is half-provisioned,
// which is a misconfiguration: fail rather than guess which half the operator meant.
//
// Both call sites use it — the migration-5 body and the re-apply after every migration run —
// because they are the same decision. An earlier revision guarded only the re-apply, so a
// database without the roles migrated to version 5 and then died on the first GRANT with
// `role "umc_runtime" does not exist`. CI caught it in the traffic lab.
func roleMatrixPresence(ctx context.Context, db *sql.DB) (haveRuntime, haveSecurity bool, err error) {
	if err := db.QueryRowContext(ctx,
		`SELECT to_regrole('umc_runtime') IS NOT NULL, to_regrole('umc_security') IS NOT NULL`).
		Scan(&haveRuntime, &haveSecurity); err != nil {
		return false, false, fmt.Errorf("store: inspect roles for the grant matrix: %w", err)
	}
	if haveRuntime != haveSecurity {
		return haveRuntime, haveSecurity, fmt.Errorf(
			"store: the role matrix is half provisioned (umc_runtime=%t umc_security=%t); "+
				"run um/deploy/postgres/roles.sql, which creates both", haveRuntime, haveSecurity)
	}
	return haveRuntime, haveSecurity, nil
}

// applyGrantMatrix installs the matrix.
//
// It is called at the end of a migration run. It is deliberately NOT called on every Center
// start: the serving role holds no DDL privilege, so it could not, and a grant that silently
// no-ops is worse than one that is never attempted.
//
// The caller may be the schema owner (the migrator, during provisioning) or a role that owns
// nothing (the serving credential, when a Center migrates a database it did not create). Only
// the tables this login owns are rendered, because `REVOKE` is owner-only; the rest are logged
// as another owner's to apply rather than attempted and failed.
func applyGrantMatrix(ctx context.Context, db *sql.DB) error {
	haveRuntime, _, err := roleMatrixPresence(ctx, db)
	if err != nil {
		return err
	}
	if !haveRuntime {
		return nil
	}
	// Which of the classified tables does THIS login own? `REVOKE` is owner-only, so the
	// subset decides what can be installed at all. Resolving it first turns the re-apply into
	// a no-op for a role that owns nothing — the serving credential the Center normally
	// connects as — instead of a run that aborts on statement 13 of 161 with 42501 and takes
	// the start down with it.
	var schema string
	if err := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return fmt.Errorf("store: resolve current schema for the grant matrix: %w", err)
	}
	// Per relation, NOT `REVOKE ... ON ALL TABLES IN SCHEMA`: that form requires ownership of
	// EVERY relation in the schema and aborts as a whole on the first one the migrator does
	// not own. One unrelated table — a monitoring probe, something an operator left behind —
	// would then leave the schema-wide TRUNCATE deny unapplied while reporting success for
	// every table before it. Verified: a `role_matrix_probe` owned by the bootstrap superuser
	// made exactly that statement fail.
	rows, err := db.QueryContext(ctx, `
		SELECT c.relname, pg_has_role(c.relowner, 'USAGE') AS owned
		  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = $1 AND c.relkind IN ('r','p')
		 ORDER BY c.relname`, schema)
	if err != nil {
		return fmt.Errorf("store: list relations for the grant matrix: %w", err)
	}
	type relation struct {
		name  string
		owned bool
	}
	var relations []relation
	owned := make(map[string]bool, len(grantMatrix))
	present := make(map[string]bool, len(grantMatrix))
	for rows.Next() {
		var rel relation
		if err := rows.Scan(&rel.name, &rel.owned); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: scan relation for the grant matrix: %w", err)
		}
		relations = append(relations, rel)
		present[rel.name] = true
		if rel.owned {
			owned[rel.name] = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("store: iterate relations for the grant matrix: %w", err)
	}
	_ = rows.Close()
	var absent, unowned []string
	for _, t := range grantMatrix {
		if !present[t.Table] {
			absent = append(absent, t.Table)
			continue
		}
		if !owned[t.Table] {
			unowned = append(unowned, t.Table)
		}
	}
	// A classified table that does not exist is not a table whose privileges can be skipped:
	// it means the schema is incomplete, and reporting the matrix as installed would be a lie.
	if len(absent) > 0 {
		return fmt.Errorf("store: the grant matrix classifies %d table(s) that do not exist "+
			"in schema %q: %s; refusing to report the privileges as installed",
			len(absent), schema, strings.Join(absent, ", "))
	}
	statements := grantMatrixSQLFor(owned)
	if len(statements) == 0 {
		// Nothing to install, but the TRUNCATE sweep below still runs: it covers the
		// relations this login owns even when none of them is classified, which is the
		// fail-closed case for a table a migration added and nobody classified yet.
		log.Printf("store: grant matrix not applied: this login owns none of the %d classified "+
			"tables and REVOKE is owner-only. The schema owner (umc_migrator) installs it during "+
			"provisioning; serving continues with the privileges already in place", len(grantMatrix))
	}
	if len(unowned) > 0 {
		log.Printf("store: grant matrix covers %d of %d classified table(s); %d are owned by "+
			"another role and are that owner's to revoke: %s",
			len(grantMatrix)-len(unowned), len(grantMatrix), len(unowned),
			strings.Join(unowned, ", "))
	}
	for i, stmt := range statements {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			// Report WHERE it stopped. The caller distinguishes "this role may not grant at all"
			// (statement 0, which is the expected state when the Center starts as the serving
			// role and the migrator already installed the matrix) from "the matrix was applied
			// part-way and then failed" — which is a real inconsistency and must not be logged
			// as a benign skip. An earlier revision collapsed both into a single `return nil`.
			return &grantMatrixFailure{Applied: i, Total: len(statements), SQL: stmt, Err: err}
		}
	}
	// TRUNCATE is the one privilege whose absence is load-bearing on its own: a role that can
	// TRUNCATE can erase a forensic table without touching a row-level guard. The per-table
	// `REVOKE ALL` above covers every classified table; this sweep also covers the tables the
	// matrix does NOT name — a table added by a migration that has not been classified yet —
	// so the fail-closed default is "no privileges at all", not "everything except DML".
	var skipped []string
	for _, rel := range relations {
		if !rel.owned {
			// Not ours to revoke — record it rather than pretend it was covered.
			skipped = append(skipped, rel.name)
			continue
		}
		for _, r := range grantRoles {
			stmt := fmt.Sprintf("REVOKE TRUNCATE ON TABLE %s FROM %s", quoteSQLIdent(rel.name), r.Name)
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("store: apply grant matrix statement %q: %w", stmt, err)
			}
		}
	}
	if len(skipped) > 0 {
		log.Printf("store: TRUNCATE sweep skipped %d relation(s) owned by another role: %s",
			len(skipped), strings.Join(skipped, ", "))
	}
	return nil
}

// grantMatrixFailure says how far the matrix got before it failed.
//
// It exists because the two failures mean different things. A role that holds no GRANT
// privilege fails on the FIRST statement, before anything changed — that is the documented
// steady state of a Center started as the serving role, and the caller logs it and serves. A
// failure after N statements means the database is now in a state that is neither the old
// matrix nor the new one, and the caller must fail the start rather than describe it as a skip.
type grantMatrixFailure struct {
	Applied int
	Total   int
	SQL     string
	Err     error
}

func (e *grantMatrixFailure) Error() string {
	return fmt.Sprintf("store: apply grant matrix statement %d of %d (%q): %v",
		e.Applied+1, e.Total, e.SQL, e.Err)
}

func (e *grantMatrixFailure) Unwrap() error { return e.Err }

// quoteIdent quotes a PostgreSQL identifier. Schema names come from the catalogue, not from
// user input, but quoting is still correct and cheap.
func quoteSQLIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}
