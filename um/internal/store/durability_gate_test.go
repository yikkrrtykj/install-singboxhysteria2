//go:build linux || windows || darwin

package store

// E3.1 — A NON-CONFORMING CLUSTER MUST FAIL TO START.
//
// Contract gate: "Startup assertions enforce `synchronous_commit=on`, `fsync=on`,
// `full_page_writes=on`, `wal_level>=replica`; a non-conforming cluster **fails to
// start**".
//
// `verifyPostgresDurability` implements the check, and it is called by `OpenPostgres` —
// so failing to open IS failing to start. But there was no test proving the fail-closed
// behaviour actually fires. A verification that never rejects anything is indistinguishable
// from no verification, and the whole "ACK only after a durable commit" promise rests on it.
//
// HOW THE NON-CONFORMANCE IS CREATED
// ----------------------------------
// `ALTER DATABASE <db> SET synchronous_commit = 'off'` applies to sessions connecting to
// THAT database only. This is deliberate: it must not weaken the shared test cluster for
// other tests, and it is exactly the shape of a real misconfiguration (one deployment's
// database, not the whole server).
//
//	UM_E_DURABILITY_GATE=1
//	UM_E_SUPERUSER_DSN=postgres://...   (needs ALTER DATABASE)
//	UM_TEST_POSTGRES_DSN=postgres://...um_durability_probe (the victim database)

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestNonConformingClusterFailsToStart(t *testing.T) {
	if os.Getenv("UM_E_DURABILITY_GATE") != "1" {
		t.Skip("UM_E_DURABILITY_GATE not set: the fail-closed startup gate is opt-in")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires PostgreSQL")
	}
	adminDSN := strings.TrimSpace(os.Getenv("UM_E_SUPERUSER_DSN"))
	if adminDSN == "" {
		t.Skip("UM_E_SUPERUSER_DSN not set: ALTER DATABASE needs a bootstrap superuser")
	}
	victimDSN := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	if victimDSN == "" {
		t.Skip("UM_TEST_POSTGRES_DSN not set")
	}
	victimDB := databaseNameFromDSN(victimDSN)
	if victimDB == "" {
		t.Fatalf("cannot read a database name from UM_TEST_POSTGRES_DSN")
	}

	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatalf("open superuser: %v", err)
	}
	// NOTE: no `defer admin.Close()` here. Defers run BEFORE t.Cleanup callbacks, so a
	// deferred Close would leave the RESET below running against a closed handle — which is
	// exactly what happened on the first version of this test (the warning proved it).
	t.Cleanup(func() { _ = admin.Close() })
	ctx := context.Background()

	// Confirm the pre-condition: a HEALTHY database opens fine, so the failure below is
	// attributable to the setting and not to a broken DSN.
	healthy := OpenPostgresForTestDSN(t, victimDSN)
	if err := healthy.Close(); err != nil {
		t.Fatalf("close healthy store: %v", err)
	}
	t.Log("baseline: a conforming database opens successfully")

	// Break durability for this database only.
	if _, err := admin.ExecContext(ctx,
		`ALTER DATABASE `+quoteIdent(victimDB)+` SET synchronous_commit = 'off'`); err != nil {
		t.Fatalf("set non-conforming setting: %v", err)
	}
	// Every NEW session to that database inherits it; the old pool above is closed.
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		if _, err := admin.ExecContext(cleanupCtx,
			`ALTER DATABASE `+quoteIdent(victimDB)+` RESET synchronous_commit`); err != nil {
			t.Logf("WARNING: could not reset synchronous_commit on %s: %v "+
				"(later tests connecting to this database will also fail closed)", victimDB, err)
		}
	})

	// The server now reports synchronous_commit=off for this database. If the report did
	// NOT change, the test would be vacuous — assert the pre-condition explicitly.
	sessions, err := sql.Open("pgx", victimDSN)
	if err != nil {
		t.Fatalf("open victim session: %v", err)
	}
	var observed string
	if err := sessions.QueryRowContext(ctx, `SHOW synchronous_commit`).Scan(&observed); err != nil {
		_ = sessions.Close()
		t.Fatalf("read synchronous_commit: %v", err)
	}
	_ = sessions.Close()
	if strings.TrimSpace(observed) != "off" {
		t.Fatalf("the non-conforming setting did not take effect (SHOW synchronous_commit = %q); "+
			"the test would prove nothing", observed)
	}
	t.Logf("server now reports synchronous_commit=%s for this database", observed)

	// ---- the decisive assertion: opening must FAIL ------------------------
	store, err := tryOpenPostgres(victimDSN)
	if err == nil {
		_ = store.Close()
		t.Fatal("a cluster with synchronous_commit=off OPENED successfully; the fail-closed " +
			"durability gate did not fire, so the Center would run believing every ACK is durable " +
			"(contract gate E3.1)")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "synchronous_commit") {
		t.Fatalf("opening failed, but not because of the durability contract — the error must "+
			"name the offending setting so an operator can fix it: %v", err)
	}
	t.Logf("refused to start: %v", err)
}

// tryOpenPostgres opens without the test harness's automatic failure, so the test can
// assert on the error instead of being aborted.
func tryOpenPostgres(dsn string) (*Store, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30_000_000_000)
	defer cancel()
	cfg, err := PGConfigFromEnv(dsn)
	if err != nil {
		return nil, err
	}
	return OpenPostgres(ctx, cfg)
}

// databaseNameFromDSN extracts the database path component of a postgres URL.
func databaseNameFromDSN(dsn string) string {
	rest := dsn
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return ""
	}
	name := rest[slash+1:]
	if q := strings.Index(name, "?"); q >= 0 {
		name = name[:q]
	}
	return name
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
