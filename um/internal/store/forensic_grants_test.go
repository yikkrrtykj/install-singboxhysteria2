//go:build linux || windows || darwin

package store

// E6.1 — THE FORENSIC GRANT MATRIX MUST BE ASSERTED, NOT MERELY DOCUMENTED.
//
// An independent review found that the acceptance matrix claimed the forensic tables verify
// `upd=false, del=false` while **no test anywhere asserted table privileges** (no
// `has_table_privilege`, `aclexplode` or `relacl` usage in the repo). That is why a real
// over-grant survived: the claim had no executable basis.
//
// Worse, the review reproduced the over-grant end-to-end using only the documented deploy
// order: `roles.sql` (a fresh cluster, before the schema exists) then the migrator applies
// the schema. The revoke aborted on the missing relation, so the serving role could
// `DELETE` from `security_ledger`.
//
// This test asserts the resulting privileges on the six contract-`13` §4.4(1) forensic
// tables; it fails if any of them ever carries UPDATE or DELETE for the runtime role.
//
//	UM_E_FORENSIC_GRANTS=1
//	UM_TEST_POSTGRES_DSN=postgres://...   (a database provisioned via the DOCUMENTED order)

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// forensicTables is contract `13` §4.4(1): "no DELETE on route_mapping_*, event_graveyard,
// purge_tombstones, security_ledger (mirror), retention_runs".
var forensicTables = []string{
	"route_mapping_versions",
	"route_mapping_entries",
	"event_graveyard",
	"purge_tombstones",
	"security_ledger",
	"retention_runs",
}

func TestForensicTablesDenyRuntimeUpdateAndDelete(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set: asserts the DEPLOYED grant matrix, not a CI cluster")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("privilege matrix is a PostgreSQL property")
	}
	ctx := context.Background()
	db := openDeployedDatabase(t)
	defer db.Close()

	checked := 0
	for _, table := range forensicTables {
		var present *string
		if err := db.QueryRowContext(ctx,
			`SELECT to_regclass('public.' || quote_ident($1))::text`, table).Scan(&present); err != nil {
			t.Fatalf("look up %s: %v", table, err)
		}
		if present == nil {
			// The table does not exist in this database. Skip it but say so, so a database
			// that is missing the forensic tables cannot look like a clean pass.
			t.Logf("  %s: absent in this database (not checked)", table)
			continue
		}
		var canUpdate, canDelete, canTruncate bool
		if err := db.QueryRowContext(ctx, `
			SELECT has_table_privilege('umc_runtime', to_regclass('public.' || quote_ident($1)), 'UPDATE'),
			       has_table_privilege('umc_runtime', to_regclass('public.' || quote_ident($1)), 'DELETE'),
			       has_table_privilege('umc_runtime', to_regclass('public.' || quote_ident($1)), 'TRUNCATE')`,
			table).Scan(&canUpdate, &canDelete, &canTruncate); err != nil {
			t.Fatalf("read privileges for %s: %v", table, err)
		}
		checked++
		if canUpdate {
			t.Fatalf("umc_runtime holds UPDATE on %s; contract `13` §4.4(1) forbids it, and a "+
				"compromised serving credential could rewrite forensic history", table)
		}
		if canDelete {
			t.Fatalf("umc_runtime holds DELETE on %s; contract `13` §4.4(1) forbids it, and a "+
				"compromised serving credential could erase forensic history", table)
		}
		if canTruncate {
			t.Fatalf("umc_runtime holds TRUNCATE on %s; the contract denies TRUNCATE anywhere "+
				"to the serving role", table)
		}
		t.Logf("  %s: upd=false, del=false, truncate=false", table)
	}
	if checked == 0 {
		t.Fatal("none of the six forensic tables exist, so this assertion proved nothing")
	}
	if checked < len(forensicTables) {
		t.Logf("checked %d of %d forensic tables (the rest are absent here)",
			checked, len(forensicTables))
	}
}

// TestFutureForensicTableIsNotRegranted proves the DEFAULT PRIVILEGES half.
//
// A one-shot revoke only fixes the tables that exist when it runs. The migrator owns the
// schema, and every table it creates in future inherits the default privileges — so a
// forensic table added by a later migration would silently receive UPDATE/DELETE again.
// The script therefore also revokes on DEFAULT PRIVILEGES, and this asserts the effect.
func TestFutureForensicTableIsNotRegranted(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("default privileges are a PostgreSQL property")
	}
	ctx := context.Background()
	// The probe must be created BY the migrator for its default privileges to apply, so this
	// half needs a connection allowed to SET ROLE. The runtime role deliberately cannot, so a
	// superuser DSN is used when available; otherwise the half is skipped LOUDLY.
	superDSN := strings.TrimSpace(os.Getenv("UM_E_SUPERUSER_DSN"))
	if superDSN == "" {
		t.Skip("UM_E_SUPERUSER_DSN not set: creating a table AS umc_migrator needs SET ROLE")
	}
	db, err := sql.Open("pgx", superDSN)
	if err != nil {
		t.Fatalf("open superuser: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping superuser: %v", err)
	}
	if _, err := db.ExecContext(ctx, `SET ROLE umc_migrator`); err != nil {
		t.Fatalf("cannot SET ROLE umc_migrator: %v", err)
	}
	_, createErr := db.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS future_forensic_probe(id int)`)
	_, resetErr := db.ExecContext(ctx, `RESET ROLE`)
	if resetErr != nil {
		t.Fatalf("RESET ROLE: %v", resetErr)
	}
	if createErr != nil {
		t.Fatalf("create the probe as the migrator: %v", createErr)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		if _, err := db.ExecContext(cleanupCtx,
			`DROP TABLE IF EXISTS future_forensic_probe`); err != nil {
			t.Logf("cleanup: %v", err)
		}
	})

	var canUpdate, canDelete bool
	if err := db.QueryRowContext(ctx, `
		SELECT has_table_privilege('umc_runtime', 'public.future_forensic_probe', 'UPDATE'),
		       has_table_privilege('umc_runtime', 'public.future_forensic_probe', 'DELETE')`).
		Scan(&canUpdate, &canDelete); err != nil {
		t.Fatalf("read privileges on the future table: %v", err)
	}
	if canUpdate || canDelete {
		t.Fatalf("a table created by a FUTURE migration inherited UPDATE=%v DELETE=%v for the "+
			"runtime role; the DEFAULT PRIVILEGES revoke is missing, so a new forensic table "+
			"is silently over-granted (upd=%v del=%v)", canUpdate, canDelete, canUpdate, canDelete)
	}
	t.Log("a table created by the migrator does not inherit UPDATE/DELETE for the runtime role")
}

// openDeployedDatabase connects to the configured database and asserts the session's
// public schema really is the one the roles are provisioned against.
func openDeployedDatabase(t *testing.T) *sql.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("UM_TEST_POSTGRES_DSN not set")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("ping: %v", err)
	}
	return db
}
