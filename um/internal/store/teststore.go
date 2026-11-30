//go:build linux || windows || darwin

package store

// Test-database helper (UM-E E0).
//
// Every Center behaviour contract must be provable on PostgreSQL, not only on
// SQLite. This helper lets one harness run twice:
//
//   UM_TEST_POSTGRES_DSN set   -> a private PostgreSQL schema per test
//   UM_TEST_POSTGRES_DSN unset -> a temporary SQLite file (oracle/compat)
//
// It is defined in a non-test file so other packages' tests can use it, and it
// never touches a production database: a fresh schema is created and dropped.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestEngine reports which engine the test harness will use.
type TestEngine string

const (
	// TestEngineSQLite is the legacy/oracle engine.
	TestEngineSQLite TestEngine = "sqlite"
	// TestEnginePostgres is the production engine.
	TestEnginePostgres TestEngine = "postgres"
)

// TestEngineFromEnv reports the engine selected by UM_TEST_POSTGRES_DSN.
func TestEngineFromEnv() TestEngine {
	if strings.TrimSpace(testDSNFromEnv()) == "" {
		return TestEngineSQLite
	}
	return TestEnginePostgres
}

func testDSNFromEnv() string { return envString("UM_TEST_POSTGRES_DSN") }

// OpenForTest opens a Center store for one test.
//
// reopen returns a fresh handle onto the same database (used by restart/durability
// tests). Both handles are closed automatically at test cleanup.
func OpenForTest(tb testing.TB) (st *Store, reopen func() *Store) {
	tb.Helper()
	if TestEngineFromEnv() == TestEngineSQLite {
		dir := tb.TempDir()
		path := filepath.Join(dir, "private", "center.db")
		first, err := OpenSQLite(path)
		if err != nil {
			tb.Fatalf("open sqlite test store: %v", err)
		}
		tb.Cleanup(func() { _ = first.Close() })
		return first, func() *Store {
			next, err := OpenSQLite(path)
			if err != nil {
				tb.Fatalf("reopen sqlite test store: %v", err)
			}
			tb.Cleanup(func() { _ = next.Close() })
			return next
		}
	}

	dsn := testDSNFromEnv()
	schema := "um_t_" + testSuffix(tb)
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		tb.Fatalf("open postgres admin connection: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := admin.ExecContext(ctx, `CREATE SCHEMA `+quoteTestIdent(schema)); err != nil {
		_ = admin.Close()
		tb.Fatalf("create postgres test schema: %v", err)
	}
	_ = admin.Close()
	tb.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		conn, err := sql.Open("pgx", dsn)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.ExecContext(cleanupCtx, `DROP SCHEMA IF EXISTS `+quoteTestIdent(schema)+` CASCADE`)
	})
	scoped := dsn
	if strings.Contains(scoped, "?") {
		scoped += "&search_path=" + schema
	} else {
		scoped += "?search_path=" + schema
	}
	first, err := OpenPostgres(ctx, PGConfig{DSN: scoped, MaxConns: 12, MinIdle: 2})
	if err != nil {
		tb.Fatalf("open postgres test store: %v", err)
	}
	tb.Cleanup(func() { _ = first.Close() })
	return first, func() *Store {
		next, err := OpenPostgres(ctx, PGConfig{DSN: scoped, MaxConns: 12, MinIdle: 2})
		if err != nil {
			tb.Fatalf("reopen postgres test store: %v", err)
		}
		tb.Cleanup(func() { _ = next.Close() })
		return next
	}
}

// OpenForTestOnly opens a single store handle for a test.
func OpenForTestOnly(tb testing.TB) *Store {
	tb.Helper()
	st, _ := OpenForTest(tb)
	return st
}

func testSuffix(tb testing.TB) string {
	tb.Helper()
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		tb.Fatalf("random test schema suffix: %v", err)
	}
	return strings.ToLower(hex.EncodeToString(buf))
}

func quoteTestIdent(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func envString(name string) string {
	return strings.TrimSpace(os.Getenv(name))
}

// EngineLabelForTest returns the DBPath label a Center config should report for
// the engine under test. PostgreSQL has no file path; the label names the engine.
func EngineLabelForTest(st *Store) string {
	if st == nil {
		return ""
	}
	if st.RuntimeDialect() == "postgres" {
		return "postgres://um-test"
	}
	return st.Path()
}

// RawForTest exposes a raw handle for tests that must assert on physical state.
// On PostgreSQL it is scoped to the private test schema; on SQLite it is the
// temp database file. Both are test-only surfaces.
func RawForTest(tb testing.TB, st *Store) *sql.DB {
	tb.Helper()
	if st.dialect == dialectPostgres {
		return st.db
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(st.path)+"?_pragma=busy_timeout(5000)")
	if err != nil {
		tb.Fatalf("open raw sqlite handle: %v", err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	return db
}

// OpenForTestAt opens a test store keyed by key, so a "restart" of the Center in
// one test re-opens the SAME database instead of creating a new empty one.
// On SQLite the key is the file path; on PostgreSQL it is a per-test schema name
// remembered for the lifetime of the test binary.
func OpenForTestAt(tb testing.TB, key string) *Store {
	tb.Helper()
	if TestEngineFromEnv() == TestEngineSQLite {
		st, err := OpenSQLite(key)
		if err != nil {
			tb.Fatalf("open sqlite test store at %q: %v", key, err)
		}
		tb.Cleanup(func() { _ = st.Close() })
		return st
	}
	dsn := testDSNFromEnv()
	schema := testSchemaFor(tb, key)
	scoped := dsn
	if strings.Contains(scoped, "?") {
		scoped += "&search_path=" + schema
	} else {
		scoped += "?search_path=" + schema
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, PGConfig{DSN: scoped, MaxConns: 12, MinIdle: 2})
	if err != nil {
		tb.Fatalf("open postgres test store at %q: %v", key, err)
	}
	tb.Cleanup(func() { _ = st.Close() })
	return st
}

// testSchemaFor returns (creating once) the PostgreSQL schema bound to key.
func testSchemaFor(tb testing.TB, key string) string {
	tb.Helper()
	testSchemaMu.Lock()
	defer testSchemaMu.Unlock()
	if testSchemas == nil {
		testSchemas = map[string]string{}
	}
	name := testSchemas[tb.Name()+"|"+key]
	if name != "" {
		return name
	}
	name = "um_t_" + testSuffix(tb)
	dsn := testDSNFromEnv()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		tb.Fatalf("open postgres admin connection: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := admin.ExecContext(ctx, `CREATE SCHEMA `+quoteTestIdent(name)); err != nil {
		_ = admin.Close()
		tb.Fatalf("create postgres test schema: %v", err)
	}
	_ = admin.Close()
	testSchemas[tb.Name()+"|"+key] = name
	tb.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		conn, err := sql.Open("pgx", dsn)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.ExecContext(cleanupCtx, `DROP SCHEMA IF EXISTS `+quoteTestIdent(name)+` CASCADE`)
	})
	return name
}

var (
	testSchemaMu sync.Mutex
	testSchemas  map[string]string
)

// OpenPostgresForTestDSN opens a store against an explicit DSN for tests that must
// control which database they use (e.g. a backup/restore drill target). It is
// test-only: the DSN still comes from the caller, never from the repository.
func OpenPostgresForTestDSN(tb testing.TB, dsn string) *Store {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, PGConfig{DSN: dsn, MaxConns: 8, MinIdle: 2})
	if err != nil {
		tb.Fatalf("open postgres test store for explicit dsn: %v", err)
	}
	tb.Cleanup(func() { _ = st.Close() })
	return st
}
