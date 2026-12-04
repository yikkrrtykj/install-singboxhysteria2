//go:build linux || windows || darwin

package store_test

// E6.1 — THE CENTER MUST BE ABLE TO START AS `umc_runtime`.
//
// The contract's role matrix (`11` §10.1) says the serving role has NO DDL, while
// `umc_migrator` owns the schema. A Center that unconditionally runs `CREATE TABLE IF NOT
// EXISTS pg_schema_migrations` at startup therefore CANNOT start as the documented service
// account — it dies with "permission denied for schema public" on every boot, even on an
// already-migrated database. That made the whole role model undeployable.
//
// The fix is that startup READS the schema version first and only attempts DDL when the
// schema is absent. This test proves both halves:
//
//   1. as `umc_runtime` on an ALREADY-MIGRATED database: opens successfully, no DDL;
//   2. as `umc_runtime` on an UNMIGRATED database: fails with an ACTIONABLE error telling
//      the operator to run migrations as the migrator role — not a bare permission denial.
//
//	UM_E_ROLE_DEPLOY=1
//	UM_E_SUPERUSER_DSN=postgres://...        (setup: migrate the database)
//	UM_E_RUNTIME_DSN=postgres://umc_runtime:pw@host/db

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestCenterStartsWithRuntimeRole(t *testing.T) {
	if os.Getenv("UM_E_ROLE_DEPLOY") != "1" {
		t.Skip("UM_E_ROLE_DEPLOY not set: the deployability gate is opt-in")
	}
	superDSN := strings.TrimSpace(os.Getenv("UM_E_SUPERUSER_DSN"))
	runtimeDSN := strings.TrimSpace(os.Getenv("UM_E_RUNTIME_DSN"))
	if superDSN == "" || runtimeDSN == "" {
		t.Skip("needs UM_E_SUPERUSER_DSN and UM_E_RUNTIME_DSN")
	}
	ctx := context.Background()

	// ---- 1. a MIGRATED database: the runtime role must open it ----------
	//
	// "Migrated" means the bookkeeping table RECORDS the applied version. A schema applied by
	// plain `psql -f schema_postgres.sql` has the tables but no version row, which the store
	// now correctly refuses (finding: re-running migrations over populated tables). The
	// fixture therefore records the version explicitly, which is what a migrator does.
	superDB := openRawOrFail(t, ctx, superDSN)
	defer superDB.Close()
	if _, err := superDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS pg_schema_migrations (
		version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL, description TEXT NOT NULL)`); err != nil {
		t.Fatalf("create bookkeeping table: %v", err)
	}
	if _, err := superDB.ExecContext(ctx,
		`INSERT INTO pg_schema_migrations(version, applied_at, description) VALUES (1, 1, 'fixture')
		 ON CONFLICT (version) DO NOTHING`); err != nil {
		t.Fatalf("record applied version: %v", err)
	}
	migrated := store.OpenPostgresForTestDSN(t, superDSN)
	if err := migrated.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	asRuntime, err := openPostgresExpecting(ctx, runtimeDSN)
	if err != nil {
		t.Fatalf("the Center CANNOT START as the runtime role on an already-migrated "+
			"database; the role model is undeployable (gate E6.1): %v", err)
	}
	if err := asRuntime.Close(); err != nil {
		t.Fatalf("close runtime store: %v", err)
	}
	t.Log("the Center opens as umc_runtime on a migrated database, issuing no DDL")

	// ---- 2. an UNMIGRATED database: the error must be actionable ----------
	drop, err := openRaw(ctx, superDSN)
	if err != nil {
		t.Fatalf("open raw superuser: %v", err)
	}
	defer drop.Close()
	// Remove the version row AND the table so the role sees a fresh database.
	for _, statement := range []string{
		`DROP TABLE IF EXISTS pg_schema_migrations CASCADE`,
	} {
		if _, err := drop.ExecContext(ctx, statement); err != nil {
			t.Fatalf("prepare unmigrated state (%s): %v", statement, err)
		}
	}

	_, err = openPostgresExpecting(ctx, runtimeDSN)
	if err == nil {
		t.Fatal("the runtime role opened an UNMIGRATED database; it either performed DDL " +
			"(which the contract denies to the serving role) or silently accepted a missing schema")
	}
	// The message must tell the operator what to DO, not just "permission denied".
	message := strings.ToLower(err.Error())
	if !strings.Contains(message, "migrat") {
		t.Fatalf("the failure on an unmigrated database is not actionable; the operator "+
			"cannot tell that migrations must be applied by another role: %v", err)
	}
	t.Logf("unmigrated database refused with an actionable error: %v", err)
}

// openPostgresExpecting opens with the real production path (OpenPostgres), which is what
// runs the durability check and the (now conditional) migration step.
func openPostgresExpecting(ctx context.Context, dsn string) (*store.Store, error) {
	cfg, err := store.PGConfigFromEnv(dsn)
	if err != nil {
		return nil, err
	}
	return store.OpenPostgres(ctx, cfg)
}

// openRaw opens a plain database handle for setup statements.
func openRaw(ctx context.Context, dsn string) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// openRawOrFail opens a plain handle for fixture statements.
func openRawOrFail(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("ping: %v", err)
	}
	return db
}
