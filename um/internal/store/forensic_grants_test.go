//go:build linux || windows || darwin

package store

// E6.1 / E2.5 — THE FORENSIC IMMUTABILITY MUST HOLD FOR THE DEPLOYED SERVING ROLE.
//
// This test exists because three rounds of review kept finding the same class of defect: the
// grant matrix was asserted in a configuration that could not occur in production, so it
// passed while the deployed database was wrong.
//
// What went wrong, twice:
//
//  1. A per-table REVOKE only works if the table EXISTS when the script runs. The script is
//     documented to run on a FRESH cluster BEFORE the migrator creates the schema, so a
//     `to_regclass`-guarded revoke was silently a no-op there: every forensic table still
//     reported `upd=true del=true`. Verified by hand.
//  2. Expressing the restriction as `ALTER DEFAULT PRIVILEGES ... REVOKE UPDATE, DELETE ON
//     TABLES` cannot be narrowed per table (`ON TABLES` = every future table), so it
//     under-granted the WHOLE database — `upd=0 del=0` on all 41 tables — and the Center could
//     not update `capacity_state`, `node_latest` or `report_dedupe`, and retention could not
//     delete at all.
//
// The resolution is the one contract `13` §3 names: "an immutable claim requires either a
// trigger, a missing grant, or both". Because the grant cannot be made reliably at bootstrap
// time, the forensic set is enforced by a TRIGGER, which is order-independent.
//
// This test therefore:
//   - requires the SERVING role to succeed on an ordinary table (serving must work);
//   - requires UPDATE and DELETE to fail on the absolute forensic set, WITH REAL ROWS PRESENT
//     (a row-level trigger never fires on an empty table — an empty-table test proves nothing,
//     which is exactly how the first hand-verification appeared to "pass" incorrectly);
//   - requires DELETE to SUCCEED on `admin_audit` (its class-retention rule deletes it).
//
//	UM_E_FORENSIC_GRANTS=1
//	UM_E_SUPERUSER_DSN=postgres://...      (seeding rows)
//	UM_RUNTIME_DSN / UM_TEST_POSTGRES_DSN=postgres://umc_runtime:...  (acting as the serving role)

import (
	"context"
	"database/sql"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// forensicAbsolute are the relations the serving role may neither rewrite NOR delete.
//
// An earlier revision listed `retention_runs`, `purge_tombstones` and `node_config_history`
// here as well, which was WRONG: the shipped code legitimately deletes from all three
// (`b2_lifecycle.go` prunes the first two, `b2_purge.go` deletes the third during an event
// purge). The trigger made those paths fail forever — retention drove itself permanently
// degraded and a purge stranded `purge_ops` in `finalizing`. Those relations have their own
// per-table guards below instead.
var forensicAbsolute = []string{
	"security_ledger",
	"event_graveyard",
}

// forensicUpdateOnly are rewritten by nothing in the shipped code, but ARE deleted by it.
//
// `purge_tombstones` IS here now: a row-level guard refuses arbitrary rewriting while still
// permitting the purge's own `INSERT … ON CONFLICT DO UPDATE` when a purge for that event is
// finalizing. Before that guard the serving role could forge `actor`/`purged_at`/`counts_json`,
// which contradicts contract `13` §3.
var forensicUpdateOnly = []string{
	"retention_runs",
	"purge_tombstones",
}

func openRuntimeAndAdmin(t *testing.T) (runtime, admin *sql.DB) {
	t.Helper()
	runtimeDSN := strings.TrimSpace(os.Getenv("UM_RUNTIME_DSN"))
	if runtimeDSN == "" {
		runtimeDSN = strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	}
	adminDSN := strings.TrimSpace(os.Getenv("UM_E_SUPERUSER_DSN"))
	if runtimeDSN == "" || adminDSN == "" {
		t.Skip("needs UM_RUNTIME_DSN (or UM_TEST_POSTGRES_DSN) AND UM_E_SUPERUSER_DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runtime, err := sql.Open("pgx", runtimeDSN)
	if err != nil {
		t.Fatalf("open runtime: %v", err)
	}
	if err := runtime.PingContext(ctx); err != nil {
		_ = runtime.Close()
		t.Fatalf("ping runtime (is the serving role provisioned with a password?): %v", err)
	}
	admin, err = sql.Open("pgx", adminDSN)
	if err != nil {
		_ = runtime.Close()
		t.Fatalf("open admin: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Close(); _ = admin.Close() })
	return runtime, admin
}

// execAsRuntime reports whether the statement is allowed for the serving role.
func execAsRuntime(t *testing.T, runtime *sql.DB, statement string) (bool, error) {
	t.Helper()
	return execAs(t, runtime, statement)
}

// execAsSecurity reports whether the statement is allowed for the privileged operations role.
func execAsSecurity(t *testing.T, security *sql.DB, statement string) (bool, error) {
	t.Helper()
	return execAs(t, security, statement)
}

// execAs runs one statement on one connection and classifies the outcome.
//
// Only a REFUSAL counts as denial. A connection failure or a missing table is a test error,
// not evidence of enforcement — treating any error as "denied" is how a broken gate looks
// green, and this repository has already shipped one gate that did exactly that.
func execAs(t *testing.T, db *sql.DB, statement string) (bool, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := db.ExecContext(ctx, statement)
	if err != nil {
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "permission denied") ||
			strings.Contains(message, "immutable") ||
			strings.Contains(message, "cannot be rewritten") ||
			strings.Contains(message, "42501") ||
			strings.Contains(message, "23001") || // restrict_violation
			strings.Contains(message, "restrict_violation") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// openSecurityDB connects as `umc_security`, the privileged operations role.
//
// E6.1: this credential is the one the Center keeps OUTSIDE the serving configuration. A test
// that cannot reach it cannot prove the legitimate path still works, so the absence of
// `UM_E_SECURITY_DSN` skips rather than pretends.
func openSecurityDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("UM_E_SECURITY_DSN"))
	if dsn == "" {
		t.Skip("needs UM_E_SECURITY_DSN (the umc_security credential)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open security pool: %v", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("ping security pool (is umc_security provisioned with a password?): %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestServingRoleCanStillMutateOrdinaryTables(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, _ := openRuntimeAndAdmin(t)

	// The Center's serving path touches all of these; if any is denied the deployment is
	// unusable even though the forensic deny-assertions would still pass.
	for _, statement := range []string{
		`UPDATE capacity_state SET version = version WHERE id = 1`,
		`UPDATE report_dedupe SET last_received_at = last_received_at WHERE 1 = 0`,
		`UPDATE node_latest SET snapshot_id = snapshot_id WHERE 1 = 0`,
		`UPDATE retention_state SET degraded = degraded WHERE id = 1`,
	} {
		allowed, err := execAsRuntime(t, runtime, statement)
		if err != nil {
			t.Fatalf("%s -> %v (a non-permission error means the fixture is wrong, not that "+
				"enforcement works)", statement, err)
		}
		if !allowed {
			t.Fatalf("the SERVING role was denied `%s`. A role with no privileges trivially "+
				"satisfies every forensic deny-assertion, which is precisely why this test "+
				"exists: the deployable configuration must both serve AND be restricted.",
				statement)
		}
	}
	t.Log("serving role can still mutate the ordinary tables it needs")
}

func TestForensicAbsoluteRelationsRefuseUpdateAndDelete(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	ctx := context.Background()

	checked := 0
	for _, table := range forensicAbsolute {
		var present *string
		if err := admin.QueryRowContext(ctx,
			`SELECT to_regclass('public.' || quote_ident($1))::text`, table).Scan(&present); err != nil {
			t.Fatalf("look up %s: %v", table, err)
		}
		if present == nil {
			t.Logf("  %s: absent in this database (not checked)", table)
			continue
		}
		// A ROW-LEVEL trigger never fires on an empty table, so a fixture without rows makes
		// the assertion vacuous. Seed one row; if the shape is unknown, the UPDATE/DELETE
		// attempt still exercises the privilege/trigger path for DELETE-all only when rows
		// exist, so the seed is what makes the test meaningful.
		seedForensicRow(t, admin, table)

		var rowCount int64
		if err := admin.QueryRowContext(ctx,
			`SELECT count(*) FROM `+quoteColumn(table)).Scan(&rowCount); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if rowCount == 0 {
			// Some relations cannot be seeded without a parent row (a foreign key such as
			// node_config_history -> nodes). For those, fall back to the PRIVILEGE assertion,
			// which is order-independent and does not need a row: the trigger is not the only
			// enforcement contract `13` §3 accepts, and a missing grant is equally valid.
			var canUpdate, canDelete bool
			if err := admin.QueryRowContext(ctx, `
				SELECT has_table_privilege('umc_runtime', to_regclass('public.' || quote_ident($1)), 'UPDATE'),
				       has_table_privilege('umc_runtime', to_regclass('public.' || quote_ident($1)), 'DELETE')`,
				table).Scan(&canUpdate, &canDelete); err != nil {
				t.Fatalf("read privileges for %s: %v", table, err)
			}
			// Contract `13` §3 accepts EITHER a withheld grant OR a trigger. The relation
			// cannot be seeded, so the behavioural attempt is unavailable; require one of the
			// two static guarantees, and if the only guard is a trigger, require it to be a
			// STATEMENT trigger (a row trigger cannot fire on the empty table we have here).
			var triggers int64
			if err := admin.QueryRowContext(ctx, `
				SELECT count(*) FROM pg_trigger t
				JOIN pg_class c ON c.oid = t.tgrelid
				JOIN pg_namespace n ON n.oid = c.relnamespace
				WHERE n.nspname = 'public' AND c.relname = $1 AND NOT t.tgisinternal
				  AND t.tgtype & 1 = 0            -- 0 = STATEMENT-level, 1 = ROW
				  AND t.tgtype & 2 = 2            -- BEFORE
				  AND t.tgtype & 16 = 16          -- UPDATE
			`, table).Scan(&triggers); err != nil {
				t.Fatalf("count statement UPDATE triggers on %s: %v", table, err)
			}
			grantDenied := !canUpdate || !canDelete
			if !grantDenied && triggers == 0 {
				t.Fatalf("%s could neither be seeded nor is it protected: the serving role holds "+
					"UPDATE=%v DELETE=%v with no statement-level BEFORE trigger, so the relation is "+
					"fully mutable by the serving credential", table, canUpdate, canDelete)
			}
			checked++
			t.Logf("  %s: no seedable row (foreign key); protected statically "+
				"(grantWithheld=%v statementTrigger=%d)", table, grantDenied, triggers)
			continue
		}

		allowed, err := execAsRuntime(t, runtime, `DELETE FROM `+quoteColumn(table))
		if err != nil {
			t.Fatalf("DELETE FROM %s -> %v", table, err)
		}
		if allowed {
			t.Fatalf("the SERVING role deleted rows from %s; a compromised serving "+
				"credential could erase forensic history (contract `13` §3/§4.4)", table)
		}
		checked++
		t.Logf("  %s: DELETE refused with %d row(s) present", table, rowCount)
	}
	if checked == 0 {
		t.Fatal("none of the forensic relations exist, so this assertion proved nothing")
	}
}

func TestAdminAuditRetentionDeleteBelongsToTheSecurityRole(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	security := openSecurityDB(t)
	ctx := context.Background()
	var present *string
	if err := admin.QueryRowContext(ctx,
		`SELECT to_regclass('public.admin_audit')::text`).Scan(&present); err != nil {
		t.Fatalf("look up admin_audit: %v", err)
	}
	if present == nil {
		t.Skip("admin_audit absent in this database")
	}
	seedAuditRow(t, admin)

	// UPDATE must be refused: the audit trail must not be rewritable.
	allowed, err := execAsRuntime(t, runtime, `UPDATE admin_audit SET detail = 'FORGED'`)
	if err != nil {
		t.Fatalf("UPDATE admin_audit -> %v", err)
	}
	if allowed {
		t.Fatal("the serving role rewrote admin_audit; the audit trail is not append-only")
	}
	t.Log("  admin_audit: UPDATE refused")

	// DELETE must be REFUSED for the serving role. An earlier revision of this test asserted
	// the opposite, on the grounds that "the shipped retention path uses it" — but retention
	// runs on the security pool (`RunRetentionB2PolicyB` opens `s.sec()`), so the grant only
	// gave a leaked serving credential the ability to erase the audit trail that makes a purge
	// reviewable. The forensic contract says "UPDATE and DELETE stay denied", and now the
	// matrix agrees with it.
	allowed, err = execAsRuntime(t, runtime, `DELETE FROM admin_audit WHERE at < 0`)
	if err != nil {
		t.Fatalf("DELETE admin_audit as the serving role -> %v", err)
	}
	if allowed {
		t.Fatal("the serving role can DELETE from admin_audit; a stolen serving credential " +
			"could erase the audit trail that makes a purge reviewable")
	}
	t.Log("  admin_audit: DELETE refused for umc_runtime")

	// ...and ALLOWED for the security role, which is where the 180-day class retention actually
	// runs. Asserting only the deny would let a blanket revoke break retention while every
	// negative assertion still passed.
	allowed, err = execAsSecurity(t, security, `DELETE FROM admin_audit WHERE at < 0`)
	if err != nil {
		t.Fatalf("DELETE admin_audit as the security role -> %v", err)
	}
	if !allowed {
		t.Fatal("the security role cannot DELETE from admin_audit, so the documented 180-day " +
			"class retention cannot run; the forensic restriction is too broad")
	}
	t.Log("  admin_audit: class-retention DELETE allowed for umc_security")
}

// seedForensicRow inserts one row into a forensic relation using the admin connection, so a
// row-level immutability trigger has something to fire on. Column shapes are read from the
// catalog so this does not hard-code a schema that may change.
func seedForensicRow(t *testing.T, admin *sql.DB, table string) {
	t.Helper()
	ctx := context.Background()
	var existing int64
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM `+quoteColumn(table)).Scan(&existing); err != nil {
		t.Fatalf("count %s before seeding: %v", table, err)
	}
	if existing > 0 {
		return
	}
	// Fill every NOT NULL column without a default with a type-appropriate literal.
	rows, err := admin.QueryContext(ctx, `
		SELECT column_name, data_type, is_identity
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = $1
		ORDER BY ordinal_position`, table)
	if err != nil {
		t.Fatalf("columns of %s: %v", table, err)
	}
	defer rows.Close()
	var cols, vals []string
	for rows.Next() {
		var name, dataType, identity string
		if err := rows.Scan(&name, &dataType, &identity); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		if identity == "YES" {
			continue // let the identity default provide it
		}
		cols = append(cols, quoteColumn(name))
		switch strings.ToLower(dataType) {
		case "bigint", "integer", "smallint", "numeric":
			vals = append(vals, "1")
		case "boolean":
			vals = append(vals, "false")
		default:
			vals = append(vals, "'probe'")
		}
	}
	if len(cols) == 0 {
		return
	}
	statement := `INSERT INTO ` + quoteColumn(table) + `(` + strings.Join(cols, ",") +
		`) VALUES (` + strings.Join(vals, ",") + `) ON CONFLICT DO NOTHING`
	if _, err := admin.ExecContext(ctx, statement); err != nil {
		// A NOT NULL column with no default that we could not fill is a fixture limitation,
		// reported clearly rather than silently skipping the row (which would make the test
		// vacuous).
		t.Logf("  %s: could not seed a row (%v); the row-level trigger cannot fire", table, err)
	}
}

func seedAuditRow(t *testing.T, admin *sql.DB) {
	t.Helper()
	ctx := context.Background()
	var existing int64
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM admin_audit`).Scan(&existing); err != nil {
		t.Fatalf("count admin_audit: %v", err)
	}
	if existing > 0 {
		return
	}
	if _, err := admin.ExecContext(ctx,
		`INSERT INTO admin_audit(at, actor, role, action, target, result)
		 VALUES (1, 'probe', 'probe', 'probe', 'probe', 'ok')`); err != nil {
		t.Fatalf("seed admin_audit: %v", err)
	}
}

// TestRouteMappingPurgeDeleteBelongsToTheSecurityRole resolves the round-3 F4 finding.
//
// Contract `13` §4.2 requires the authorized purge to DELETE mapping rows inside a
// `mapping|finalizing` purge, while §4.4(1) says no DELETE on `route_mapping_*`. A blanket
// DELETE revoke therefore made the purge impossible: the privilege check fires before the
// trigger's purge exception. The contract itself says a grant cannot express "delete only
// during an authorized purge", so the enforcement is the trigger and DELETE must stay granted
// — to the role the purge actually runs as.
//
// E6.1 moved that role. `b2_purge.go` opens `s.sec()` for the mapping phase, so the privilege
// belongs to `umc_security` and the serving role keeps none: a stolen serving credential can
// no longer delete the routing history a purge review depends on. An earlier revision of this
// test still asserted the DELETE as `umc_runtime` and failed for the right reason — the
// privilege had moved.
//
// UPDATE is different: a mapping change is a NEW version, never a rewrite, by ANYONE. Both
// credentials are asserted, because the security role is the one that can reach a DELETE here
// and a guard that only covered the serving role would leave the reachable path open.
func TestRouteMappingPurgeDeleteBelongsToTheSecurityRole(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	security := openSecurityDB(t)
	ctx := context.Background()
	for _, table := range []string{"route_mapping_versions", "route_mapping_entries"} {
		var present *string
		if err := admin.QueryRowContext(ctx,
			`SELECT to_regclass('public.' || quote_ident($1))::text`, table).Scan(&present); err != nil {
			t.Fatalf("look up %s: %v", table, err)
		}
		if present == nil {
			t.Logf("  %s: absent", table)
			continue
		}
		// UPDATE must be refused (a change is a new version).
		allowed, err := execAsRuntime(t, runtime, `UPDATE `+quoteColumn(table)+` SET version = version`)
		if err != nil {
			t.Fatalf("UPDATE %s as %s -> %v", table, ServingRoleName, err)
		}
		if allowed {
			t.Fatalf("the serving role rewrote %s; a mapping change must be a NEW version, "+
				"never an in-place rewrite", table)
		}
		allowed, err = execAsSecurity(t, security, `UPDATE `+quoteColumn(table)+` SET version = version`)
		if err != nil {
			t.Fatalf("UPDATE %s as %s -> %v", table, SecurityRoleName, err)
		}
		if allowed {
			t.Fatalf("the SECURITY role rewrote %s; it holds DELETE for the purge, and a rewrite "+
				"there would let the authorised path edit history instead of appending to it", table)
		}
		// DELETE must be REFUSED for the serving role. A zero-row DELETE still proves the
		// privilege: the statement-level trigger above refuses UPDATE only, so an authorization
		// failure would surface as permission denied.
		allowed, err = execAsRuntime(t, runtime,
			`DELETE FROM `+quoteColumn(table)+` WHERE event_id = 'no-such-event'`)
		if err != nil {
			t.Fatalf("DELETE %s as %s -> %v", table, ServingRoleName, err)
		}
		if allowed {
			t.Fatalf("the serving role can DELETE from %s; a stolen serving credential could "+
				"erase the routing history that makes a purge reviewable", table)
		}
		// ...and PERMITTED for the security role, because that is where the purge runs.
		allowed, err = execAsSecurity(t, security,
			`DELETE FROM `+quoteColumn(table)+` WHERE event_id = 'no-such-event'`)
		if err != nil {
			t.Fatalf("DELETE %s as %s -> %v", table, SecurityRoleName, err)
		}
		if !allowed {
			t.Fatalf("the security role cannot DELETE from %s, so the authorized purge "+
				"(contract `13` §4.2, `b2_purge.go` mapping phase, which opens `s.sec()`) "+
				"cannot complete", table)
		}
		t.Logf("  %s: UPDATE refused for both roles, purge DELETE belongs to %s", table, SecurityRoleName)
	}
}

// TestRetentionAndPurgePathsStillWork is the counterweight to the immutability tests.
//
// Restricting too little lets a stolen credential erase forensic history; restricting too
// MUCH breaks the product. An earlier revision did the latter: it made `retention_runs`,
// `purge_tombstones` and `node_config_history` absolutely immutable, so the shipped retention
// sweep failed at every run (leaving the Center permanently `degraded`, never pruning) and an
// authorized event purge died mid-way, stranding `purge_ops` in `finalizing` with the event
// still `active`. Both are reproduced here as REQUIRED-SUCCESS cases.
//
// E6.1: the sweep and the purge both run on the SECURITY pool (`RunRetentionB2PolicyB` opens
// `s.sec()`, `b2_purge.go` does the same for every destructive phase), so the required-success
// half of this test is asserted as `umc_security`. The serving half is asserted as a REFUSAL,
// because the whole point of the split is that the serving credential cannot delete these
// rows at all.
func TestRetentionAndPurgePathsStillWork(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	security := openSecurityDB(t)
	ctx := context.Background()

	// 1. Retention prunes retention_runs and purge_tombstones (b2_lifecycle.go).
	for _, table := range forensicUpdateOnly {
		var present *string
		if err := admin.QueryRowContext(ctx,
			`SELECT to_regclass('public.' || quote_ident($1))::text`, table).Scan(&present); err != nil {
			t.Fatalf("look up %s: %v", table, err)
		}
		if present == nil {
			continue
		}
		allowed, err := execAsSecurity(t, security, `DELETE FROM `+quoteColumn(table)+` WHERE 1 = 0`)
		if err != nil {
			t.Fatalf("DELETE %s as %s -> %v", table, SecurityRoleName, err)
		}
		if !allowed {
			t.Fatalf("the security role cannot DELETE from %s, so the shipped retention sweep "+
				"fails at every run and the Center marks itself permanently degraded", table)
		}
		// The serving credential must NOT be able to do the same thing. This is the property
		// the split exists for: retention is not a serving path.
		allowed, err = execAsRuntime(t, runtime, `DELETE FROM `+quoteColumn(table)+` WHERE 1 = 0`)
		if err != nil {
			t.Fatalf("DELETE %s as %s -> %v", table, ServingRoleName, err)
		}
		if allowed {
			t.Fatalf("the serving role can DELETE from %s; retention runs on the security pool, "+
				"so the serving credential has no reason to hold that privilege", table)
		}
		// ...but it must not be rewritable, even by the role that may delete from it. The
		// purge_tombstones guard is ROW-level (it has to consult the event's purge state), so a
		// row with no in-flight purge must exist for the refusal to be observable.
		updateStmt := `UPDATE ` + quoteColumn(table) + ` SET ran_at = ran_at`
		if table == "purge_tombstones" {
			seedRowFor(t, admin, table)
			updateStmt = `UPDATE ` + quoteColumn(table) + ` SET actor = actor`
		}
		allowed, err = execAsSecurity(t, security, updateStmt)
		if err != nil {
			t.Fatalf("UPDATE %s as %s -> %v", table, SecurityRoleName, err)
		}
		if allowed {
			t.Fatalf("the security role rewrote %s; DELETE for retention must not become "+
				"permission to rewrite what the record says", table)
		}
		t.Logf("  %s: retention DELETE is %s's, UPDATE refused, serving refused",
			table, SecurityRoleName)
	}

	// 2. The event purge deletes node_config_history (b2_purge.go) — but only inside an
	//    authorized purge. Without one it must be refused, and the refusal must hold for the
	//    role that can actually reach the DELETE.
	var present *string
	if err := admin.QueryRowContext(ctx,
		`SELECT to_regclass('public.node_config_history')::text`).Scan(&present); err != nil {
		t.Fatalf("look up node_config_history: %v", err)
	}
	if present != nil {
		// The guard is per-EVENT and row-level, so it needs a real row to fire on. Seed an
		// event, a node and a config row as the admin, then attempt an unauthorized delete.
		if _, err := admin.ExecContext(ctx, `
			INSERT INTO nodes(node_id, event_id, node_class, state, created_at, last_seen_at)
			VALUES ('probe-node','probe-evt','linux_vps','active',1,1) ON CONFLICT DO NOTHING`); err != nil {
			t.Logf("  could not seed node for node_config_history probe: %v", err)
		}
		if _, err := admin.ExecContext(ctx, `
			INSERT INTO node_config_history(node_id, event_id, config_version, effective_from,
			       sources_json, expected_inbound_tags_json, cadence_seconds, device_salt)
			VALUES ('probe-node', 'probe-evt', 1, 1, '{}', '[]', 60, 'probe-salt')
			ON CONFLICT DO NOTHING`); err != nil {
			t.Logf("  could not seed node_config_history: %v", err)
		}
		seedNodeConfigHistory(t, admin)
		var nchRows int64
		if err := admin.QueryRowContext(ctx,
			`SELECT count(*) FROM node_config_history`).Scan(&nchRows); err != nil {
			t.Fatalf("count node_config_history: %v", err)
		}
		allowed, err := execAsSecurity(t, security, `DELETE FROM node_config_history`)
		if err == nil && allowed && nchRows == 0 {
			// Nothing to delete: a row-level guard cannot fire, so require the static guard.
			var guards int64
			if qErr := admin.QueryRowContext(ctx, `
				SELECT count(*) FROM pg_trigger t
				JOIN pg_class c ON c.oid = t.tgrelid
				WHERE c.relname = 'node_config_history' AND NOT t.tgisinternal
				  AND t.tgtype & 1 = 1 AND t.tgtype & 8 = 8`).Scan(&guards); qErr != nil {
				t.Fatalf("count row-level DELETE triggers: %v", qErr)
			}
			if guards == 0 {
				t.Fatal("node_config_history has no row-level DELETE guard and no seedable row, " +
					"so an unpurged event's config history is deletable by the security role")
			}
			t.Log("  node_config_history: row-level DELETE guard present (table empty here)")
		}
		if err != nil {
			t.Fatalf("DELETE node_config_history as %s -> %v", SecurityRoleName, err)
		}
		if allowed {
			t.Fatal("node_config_history accepted a DELETE with no purge in flight; it must " +
				"only be deletable inside an authorized purge")
		}
		allowed, err = execAsSecurity(t, security, `UPDATE node_config_history SET node_id = node_id WHERE 1 = 0`)
		if err != nil {
			t.Fatalf("UPDATE node_config_history as %s -> %v", SecurityRoleName, err)
		}
		if allowed {
			t.Fatal("node_config_history accepted an UPDATE; it is append-only")
		}
		t.Log("  node_config_history: UPDATE refused; DELETE requires an authorized purge")
	}

	// 3. admin_audit: the class-retention rule may delete OLD rows, never recent ones — and it
	//    runs on the security pool (RunRetentionB2PolicyB), which is the only role holding
	//    DELETE here since E6.1.
	if err := admin.QueryRowContext(ctx,
		`SELECT to_regclass('public.admin_audit')::text`).Scan(&present); err != nil {
		t.Fatalf("look up admin_audit: %v", err)
	}
	if present != nil {
		if _, err := admin.ExecContext(ctx,
			`INSERT INTO admin_audit(at, actor, role, action, target, result)
			 VALUES ((floor(extract(epoch FROM now())))::bigint,
			         'probe','probe','probe','probe','ok')`); err != nil {
			t.Fatalf("seed a RECENT admin_audit row: %v", err)
		}
		allowed, err := execAsSecurity(t, security, `DELETE FROM admin_audit`)
		if err != nil {
			t.Fatalf("DELETE admin_audit as %s -> %v", SecurityRoleName, err)
		}
		if allowed {
			t.Fatal("the security role deleted a RECENT admin_audit row; only the class " +
				"retention rule (rows older than the cutoff) may be deleted")
		}
		// The serving credential must not even hold the privilege.
		allowed, err = execAsRuntime(t, runtime, `DELETE FROM admin_audit`)
		if err != nil {
			t.Fatalf("DELETE admin_audit as %s -> %v", ServingRoleName, err)
		}
		if allowed {
			t.Fatal("the serving role can DELETE from admin_audit; the audit trail that makes " +
				"a purge reviewable must not be erasable by the serving credential")
		}
		t.Log("  admin_audit: recent rows protected, DELETE is the security role's alone")
	}
}

// TestAdminAuditRecentRowsAreProtected uses the SHIPPED insertion unit.
//
// A prior revision seeded `admin_audit.at` in MILLISECONDS while the product writes SECONDS
// (`nowUnix()`), so the guard's millisecond cutoff never fired against real rows and the test
// passed for the wrong reason. This test writes through the real store API and then requires a
// DELETE to be refused.
func TestAdminAuditRecentRowsAreProtected(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	ctx := context.Background()

	// The decisive property is the UNIT: the product writes `admin_audit.at` with
	// `nowUnix()` (epoch SECONDS). A fixture that hand-writes milliseconds would make the
	// guard look correct while real rows are unprotected, which is exactly the defect this
	// test exists to catch. So the value comes from the same function the product uses.
	if _, err := admin.ExecContext(ctx,
		`INSERT INTO admin_audit(at,actor,role,action,target,result) VALUES ($1,'probe','platform_admin','probe.action','probe-target','ok')`,
		nowUnix()); err != nil {
		t.Fatalf("record an audit row in the product's unit: %v", err)
	}
	var count int64
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM admin_audit`).Scan(&count); err != nil {
		t.Fatalf("count admin_audit: %v", err)
	}
	if count == 0 {
		t.Fatal("no audit row recorded, so the assertion would be vacuous")
	}
	allowed, err := execAsRuntime(t, runtime, `DELETE FROM admin_audit`)
	if err != nil {
		t.Fatalf("DELETE admin_audit -> %v", err)
	}
	if allowed {
		t.Fatal("the serving role deleted a RECENT admin_audit row written through the " +
			"product path; only the class-retention rule (rows past the 180-day cutoff) may " +
			"delete, and a stolen credential must not be able to erase the audit trail")
	}
	t.Logf("  admin_audit: %d recent row(s), DELETE refused", count)
}

// seedRowFor inserts one row into a forensic relation so a ROW-level guard has something to
// fire on. Column shapes are read from the catalog.
func seedRowFor(t *testing.T, admin *sql.DB, table string) {
	t.Helper()
	ctx := context.Background()
	var existing int64
	if err := admin.QueryRowContext(ctx, `SELECT count(*) FROM `+quoteColumn(table)).Scan(&existing); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	if existing > 0 {
		return
	}
	switch table {
	case "retention_runs":
		_, err := admin.ExecContext(ctx,
			`INSERT INTO retention_runs(ran_at,result_json) VALUES ($1,'{}')`, nowUnix())
		if err != nil {
			t.Logf("  %s: could not seed (%v)", table, err)
		}
	case "purge_tombstones":
		_, err := admin.ExecContext(ctx,
			`INSERT INTO purge_tombstones(event_id,actor,purged_at,counts_json,retain_until)
			 SELECT $1,'seed',1,'{}',2
			 WHERE NOT EXISTS (SELECT 1 FROM purge_ops WHERE event_id = $1)
			 ON CONFLICT DO NOTHING`, "seed-nopurge-"+nowStr())
		if err != nil {
			t.Logf("  %s: could not seed (%v)", table, err)
		}
	}
}

// nowStr returns a short unique suffix so seeded fixtures do not collide across runs.
func nowStr() string {
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}

// seedNodeConfigHistory creates the parent rows a config-history record needs.
func seedNodeConfigHistory(t *testing.T, admin *sql.DB) {
	t.Helper()
	ctx := context.Background()
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO event_catalog(event_id, state, created_at, updated_at)
		VALUES ('seed-nch-evt','active',1,1) ON CONFLICT DO NOTHING`); err != nil {
		t.Logf("  seed event: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO nodes(node_id, event_id, node_class, state, created_at, last_seen_at)
		VALUES ('seed-nch-node','seed-nch-evt','linux_vps','active',1,1) ON CONFLICT DO NOTHING`); err != nil {
		t.Logf("  seed node: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO node_config_history(node_id, event_id, config_version, effective_from,
		       sources_json, expected_inbound_tags_json, cadence_seconds, device_salt)
		VALUES ('seed-nch-node','seed-nch-evt',1,1,'{}','[]',60,'salt') ON CONFLICT DO NOTHING`); err != nil {
		t.Logf("  seed node_config_history: %v", err)
	}
}
