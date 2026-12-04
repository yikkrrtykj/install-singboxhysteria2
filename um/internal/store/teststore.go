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
	"fmt"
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

	// PUBLIC-SCHEMA MODE (opt-in), for gates that must observe the SHIPPED enforcement.
	//
	// The default harness creates a private schema `um_t_<suffix>` per test. That is the right
	// isolation, but it means the retention/purge/trigger tests run where the production
	// triggers do NOT exist: the schema-invariant tests pass on a database that the serving
	// role cannot actually operate. An independent review found exactly that contradiction.
	//
	// Setting UM_E_TEST_PUBLIC_SCHEMA=1 makes the harness use the real `public` schema instead,
	// so a gate can prove the shipped guarantees. It is destructive to that database, so it is
	// only for a dedicated one and is never the default.
	if strings.TrimSpace(os.Getenv("UM_E_TEST_PUBLIC_SCHEMA")) == "1" {
		cfg, cfgErr := PGConfigFromEnv(dsn)
		if cfgErr != nil {
			tb.Fatalf("resolve the postgres pool configuration: %v", cfgErr)
		}
		st, err := OpenPostgres(context.Background(), cfg)
		if err != nil {
			tb.Fatalf("open postgres store on the public schema: %v", err)
		}
		// The partition window the migrator ships covers the retention horizon around
		// `time.Now()`: active 30 d + archive tail 30 d, so roughly five months. A CI
		// database is EMPTY, so migration 2 has no history to derive extra months from
		// and the window stays at those five months around the wall clock. The fixtures
		// this harness serves, however, drive the store with a FROZEN clock (a fixed
		// `now` in 2023) so retention arithmetic is reproducible. Their rows are
		// legitimate test inputs that fall outside the production window, and without a
		// partition the very first insert is refused with SQLSTATE 23514 ("no partition
		// of relation snapshots found for row").
		//
		// The private-schema branch below has always handled this by calling
		// materializeTestPartitions; this branch did not, which is why the public gate
		// failed on a schema that was in fact correct. Materialising the same anchors
		// here keeps the two branches equivalent without widening the window production
		// actually ships: the real fail-closed boundary is still asserted separately, on
		// the shipped window, by TestPartitionInsertFailsClosed.
		materializeTestPartitions(tb, st)
		tb.Cleanup(func() { _ = st.Close() })
		return st, func() *Store {
			cfg, cfgErr := PGConfigFromEnv(dsn)
			if cfgErr != nil {
				tb.Fatalf("resolve the postgres pool configuration: %v", cfgErr)
			}
			next, err := OpenPostgres(context.Background(), cfg)
			if err != nil {
				tb.Fatalf("reopen postgres store: %v", err)
			}
			tb.Cleanup(func() { _ = next.Close() })
			return next
		}
	}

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
	materializeTestPartitions(tb, first)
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

// materializeTestPartitions gives the fixtures a home.
//
// Production ships a retention-bounded partition window (active 30 d + archive
// tail 30 d + slack, see PartitionCoverage) because a row older than that cannot
// legitimately exist: retention deletes it, and a spool replay is bounded to days.
// Many fixtures, however, drive the store with a frozen historical clock (a fixed
// `now` in 2023, or an absolute epoch) to make retention arithmetic reproducible.
// Those rows are legitimate *test* inputs but fall outside the production window.
//
// Materialising a wider window here keeps the production boundary honest instead of
// widening it for everyone: the tests still exercise the real partitioned schema and
// the real insert path, they simply have partitions for the years their fixtures
// use. The fail-closed behaviour for a genuinely out-of-window row is asserted
// separately, on the shipped window, by TestPartitionInsertFailsClosed.
func materializeTestPartitions(tb testing.TB, st *Store) {
	tb.Helper()
	// A deliberately small set of anchors rather than one wide span: partition
	// creation is not free, and the fixtures only use a handful of clocks. Adding a
	// span of years here would cost more per test than the assertions it enables.
	//
	// This list is the set of months the existing fixtures actually use. A new
	// fixture with a new clock will fail loudly with SQLSTATE 23514 ("no partition
	// of relation … found"), which is the correct, diagnosable behaviour: add the
	// month here rather than widening the window for everyone.
	anchors := []time.Time{
		// The zero-epoch edge case: a fixture stores collected_at = 0 to prove it is
		// never silently rewritten into a bucket key.
		time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC),
		// Absolute fixture epochs used across the suites.
		time.Date(2004, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2005, 3, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2009, 2, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2017, 7, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC),
		// The frozen fixture clock 1_700_000_000 (2023-11-14) plus every month its
		// relative offsets reach: -400 d, -90 d, -40 d, +90 d, +180 d.
		time.Date(2023, 5, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2023, 8, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2023, 9, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2023, 10, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2023, 11, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2023, 12, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2024, 5, 1, 0, 0, 0, 0, time.UTC),
		// 1_902_150_000, used by the traffic boundary fixtures.
		time.Date(2030, 3, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2030, 4, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2030, 5, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2030, 7, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2033, 5, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2038, 1, 1, 0, 0, 0, 0, time.UTC),
	}

	seen := map[int64]bool{}
	ctx := context.Background()
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		tb.Fatalf("begin test partition transaction: %v", err)
	}
	for _, month := range anchors {
		m := utcMonthStart(month)
		if seen[m.Unix()] {
			continue
		}
		seen[m.Unix()] = true
		for _, table := range partitionedTables {
			stmt, err := CreatePartitionSQL(table.Name, m)
			if err != nil {
				_ = tx.Rollback()
				tb.Fatalf("build test partition: %v", err)
			}
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				tb.Fatalf("materialize test partition: %v\n%s", err, stmt)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		tb.Fatalf("commit test partitions: %v", err)
	}
}

// LogicalTableSize reports the physical bytes of one LOGICAL table in the schema under
// test: the relation's own heap+indexes+TOAST plus every leaf partition beneath it.
//
// This exists because partitioning changed what "a table" means to the catalog and every
// capacity measurement written before it still asks `pg_total_relation_size(relation)`.
// Since migration 2 the six telemetry tables are partitioned PARENTS: relkind 'p', owning
// no storage, with every byte in a leaf. Measuring the parent alone therefore yields 0 —
// and a capacity report that prints "snapshots … bytes=0 … ≈ 0.00 GiB" is not a missing
// number, it is a wrong one that reads as good news. That is exactly the "show
// unavailable as 0" failure the E2/E1 work was told to avoid, and it was observed in CI
// on both `snapshots` and `traffic_observation_reports` before this helper existed.
//
// `pg_partition_tree` is used rather than a single level of `pg_inherits` so nested
// partitioning would still sum correctly.
func LogicalTableSize(tb testing.TB, st *Store, relation string) int64 {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var bytes int64
	err := st.DBForTest().QueryRowContext(ctx, `
		SELECT pg_total_relation_size(c.oid)
		     + COALESCE((
		         SELECT SUM(pg_total_relation_size(pt.relid))
		         FROM pg_partition_tree(c.oid) pt
		         WHERE pt.isleaf AND pt.relid <> c.oid
		       ), 0)
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relname = $1 AND n.nspname = current_schema()
		  AND c.relkind IN ('r', 'p')`, relation).Scan(&bytes)
	if err != nil {
		tb.Fatalf("logical size of %s: %v (a partitioned table is relkind 'p' and still has a size)", relation, err)
	}
	return bytes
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
	// PUBLIC-SCHEMA MODE must be honoured here too. An earlier revision only checked it in
	// `OpenForTest`, so the three retention/purge tests (which use this function through
	// `openTestStore`) still ran in a private schema and could not see the shipped triggers —
	// while CI claimed they ran against `public`. That is the vacuous-gate failure again.
	if strings.TrimSpace(os.Getenv("UM_E_TEST_PUBLIC_SCHEMA")) == "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cfg, cfgErr := PGConfigFromEnv(dsn)
		if cfgErr != nil {
			tb.Fatalf("resolve the postgres pool configuration: %v", cfgErr)
		}
		st, err := OpenPostgres(ctx, cfg)
		if err != nil {
			tb.Fatalf("open postgres store at %q on the public schema: %v", key, err)
		}
		// Same reason as the branch in OpenForTest: a CI database is empty, so the
		// migrator's window is only the five months around the wall clock, while these
		// fixtures use a frozen historical clock. Without the anchors the first insert
		// fails closed with SQLSTATE 23514 and the gate reports a schema bug that is not
		// there.
		materializeTestPartitions(tb, st)
		tb.Cleanup(func() { _ = st.Close() })
		return st
	}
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
	materializeTestPartitions(tb, st)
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

// ExecTestFixtureDelete removes rows from a relation that the shipped schema protects with a
// forensic trigger, for TEST FIXTURES ONLY.
//
// The triggers in `schema_postgres.sql` are production enforcement: they refuse a DELETE that
// the shipped code would never issue. Test fixtures do issue such deletes (they rewrite or
// clear history to construct a scenario), so they must say so explicitly rather than weaken
// the guard. With PostgreSQL the statement runs with the trigger disabled for this session
// only; SQLite needs nothing.
func (s *Store) ExecTestFixtureUpdate(ctx context.Context, statement string, args ...any) error {
	return s.ExecTestFixtureMutate(ctx, statement, args...)
}

// ExecTestFixtureDelete removes rows from a trigger-protected relation, for fixtures only.
func (s *Store) ExecTestFixtureDelete(ctx context.Context, statement string, args ...any) error {
	return s.ExecTestFixtureMutate(ctx, statement, args...)
}

// ExecTestFixtureMutate runs a statement with every trigger on the target relation disabled.
func (s *Store) ExecTestFixtureMutate(ctx context.Context, statement string, args ...any) error {
	if s.dialect != dialectPostgres {
		_, err := s.db.ExecContext(ctx, statement, args...)
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Disable the relation's triggers for this transaction. `session_replication_role` needs
	// superuser, which the migrated test schema deliberately is not; DISABLE TRIGGER needs
	// table ownership, which this schema does have. Exact names are read from the catalog so
	// the helper follows whatever the schema installs.
	var table string
	upper := strings.ToUpper(statement)
	if idx := strings.Index(upper, " FROM "); idx >= 0 {
		rest := strings.TrimSpace(statement[idx+6:])
		if sp := strings.IndexAny(rest, " \t\n"); sp >= 0 {
			rest = rest[:sp]
		}
		table = rest
	} else if idx := strings.Index(upper, "UPDATE "); idx == 0 {
		rest := strings.TrimSpace(statement[7:])
		if sp := strings.IndexAny(rest, " \t\n"); sp >= 0 {
			rest = rest[:sp]
		}
		table = rest
	}
	if table == "" {
		return fmt.Errorf("store: cannot determine the table of %q for the fixture delete", statement)
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT t.tgname FROM pg_trigger t
		JOIN pg_class c ON c.oid = t.tgrelid
		WHERE c.relname = $1 AND NOT t.tgisinternal`, table)
	if err != nil {
		return fmt.Errorf("store: list triggers of %s: %w", table, err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		names = append(names, name)
	}
	rows.Close()
	for _, name := range names {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+quoteTable(table)+` DISABLE TRIGGER `+quoteTable(name)); err != nil {
			return fmt.Errorf("store: disable trigger %s on %s: %w", name, table, err)
		}
	}
	if _, err := tx.ExecContext(ctx, statement, args...); err != nil {
		return err
	}
	// Re-enable before commit so the fixture cannot leave the schema unprotected.
	for _, name := range names {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+quoteTable(table)+` ENABLE TRIGGER `+quoteTable(name)); err != nil {
			return fmt.Errorf("store: re-enable trigger %s on %s: %w", name, table, err)
		}
	}
	return tx.Commit()
}

func quoteTable(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
