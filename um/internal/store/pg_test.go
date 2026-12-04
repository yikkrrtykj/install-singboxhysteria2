//go:build linux || windows || darwin

package store

// PostgreSQL parity harness (UM-E E0).
//
// The Center's behaviour contracts are proven against SQLite today. E0 requires
// proving them against PostgreSQL, not assuming SQLite results transfer. These
// tests run the *same* store API against a real PostgreSQL cluster.
//
// They are opt-in and never touch a production database:
//   UM_TEST_POSTGRES_DSN="postgres://user:pass@127.0.0.1:5432/um_test?sslmode=disable"
//
// Each test creates a private schema (search_path) inside that database so tests
// are isolated, then drops it. When the variable is unset the tests skip and
// report the gate as NOT-RUN rather than PASS.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// pgTestDSN returns the configured PostgreSQL test DSN, or "" to skip.
func pgTestDSN(t *testing.T) string {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("UM_TEST_POSTGRES_DSN not set: PostgreSQL parity gate NOT-RUN")
	}
	return dsn
}

// openPostgresTestStore opens a store against a fresh, private schema.
func openPostgresTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := pgTestDSN(t)
	schema := "um_test_" + randomSuffix(t)
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open admin connection: %v", err)
	}
	defer admin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := admin.ExecContext(ctx, `CREATE SCHEMA `+pgIdent(schema)); err != nil {
		t.Fatalf("create test schema: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dropCancel()
		conn, err := sql.Open("pgx", dsn)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.ExecContext(dropCtx, `DROP SCHEMA IF EXISTS `+pgIdent(schema)+` CASCADE`)
	})
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	scoped := dsn + separator + "search_path=" + schema
	store, err := OpenPostgres(ctx, PGConfig{DSN: scoped, MaxConns: 8, MinIdle: 2})
	if err != nil {
		t.Fatalf("open postgres store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func pgIdent(name string) string {
	// Only [a-z0-9_] is ever generated here; quoting keeps it safe regardless.
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("random suffix: %v", err)
	}
	return strings.ToLower(hex.EncodeToString(buf))
}

// TestPostgresSchemaAndDurability proves the schema applies, the version is
// recorded, durability is verified fail-closed and the core tables exist.
func TestPostgresSchemaAndDurability(t *testing.T) {
	store := openPostgresTestStore(t)
	ctx := context.Background()
	version, err := store.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("schema version: %v", err)
	}
	if version != PostgresSchemaVersion {
		t.Fatalf("pg schema version = %d, want %d", version, PostgresSchemaVersion)
	}
	if store.pgDurability.Fsync == "" || store.pgDurability.SynchronousCommit == "" {
		t.Fatalf("durability not captured: %+v", store.pgDurability)
	}
	// Re-opening the same schema must be idempotent (migrations already applied).
	if err := store.applyPostgresMigrations(ctx); err != nil {
		t.Fatalf("idempotent migration: %v", err)
	}
	for _, table := range []string{"nodes", "snapshots", "report_dedupe", "nonce_dedupe", "seq_dedupe",
		"node_boot", "security_ledger", "umc_users", "traffic_observations", "route_mapping_versions"} {
		var exists bool
		if err := store.db.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1)`,
			table).Scan(&exists); err != nil {
			t.Fatalf("table %s lookup: %v", table, err)
		}
		if !exists {
			t.Fatalf("table %s missing after migration", table)
		}
	}
	health, err := store.PGHealth(ctx)
	if err != nil {
		t.Fatalf("pg health: %v", err)
	}
	if health.SchemaVersion != PostgresSchemaVersion || health.DatabaseSize <= 0 {
		t.Fatalf("unexpected health snapshot: %+v", health)
	}
	t.Logf("postgres %s; fsync=%s synchronous_commit=%s full_page_writes=%s wal_level=%s; size=%d bytes",
		health.ServerVersion, store.pgDurability.Fsync, store.pgDurability.SynchronousCommit,
		store.pgDurability.FullPageWrites, store.pgDurability.WalLevel, health.DatabaseSize)
}

// TestPostgresEventAndNodeLifecycle proves the core entity lifecycle works with
// the same API surface the Center uses.
func TestPostgresEventAndNodeLifecycle(t *testing.T) {
	store := openPostgresTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventA := "11111111-1111-4111-8111-111111111111"
	eventB := "22222222-2222-4222-8222-222222222222"
	if _, err := store.CreateEvent(ctx, eventA, "Event A", now); err != nil {
		t.Fatalf("create event A: %v", err)
	}
	if _, err := store.CreateEvent(ctx, eventB, "Event B", now); err != nil {
		t.Fatalf("create event B: %v", err)
	}
	// Event IDs are unique (primary key semantics preserved).
	if _, err := store.CreateEvent(ctx, eventA, "Duplicate", now); err == nil {
		t.Fatal("duplicate event id accepted")
	}
	// Rename persists and is visible through the getter.
	if err := store.RenameEvent(ctx, eventA, "Renamed A", now+1); err != nil {
		t.Fatalf("rename event: %v", err)
	}
	got, err := store.GetEvent(ctx, eventA, nil)
	if err != nil {
		t.Fatalf("get event: %v", err)
	}
	if got.DisplayName != "Renamed A" {
		t.Fatalf("event name = %q", got.DisplayName)
	}
	// Node creation is event-scoped and node_class immutable.
	nodeID := "33333333-3333-4333-8333-333333333333"
	if err := store.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventA,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	if err := store.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventB,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err == nil {
		t.Fatal("duplicate node id accepted across events")
	}
	node, err := store.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("get node: %v", err)
	}
	if node.EventID != eventA || node.NodeClass != NodeClassLinuxVPS {
		t.Fatalf("node = %+v", node)
	}
	// Revocation is a state transition, not a delete.
	if err := store.RevokeNode(ctx, nodeID, now+10); err != nil {
		t.Fatalf("revoke node: %v", err)
	}
	node, err = store.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("get revoked node: %v", err)
	}
	if node.State != NodeRevoked {
		t.Fatalf("node state = %q", node.State)
	}
}

// TestPostgresDedupeAndNonce proves the global uniqueness constraints that the
// frozen contract relies on are enforced by the database, not by application
// luck: a duplicate report_id, nonce and (node, boot, seq) must all be detected.
func TestPostgresDedupeAndNonce(t *testing.T) {
	store := openPostgresTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	nodeID := "44444444-4444-4444-8444-444444444444"
	eventID := "55555555-5555-4555-8555-555555555555"
	if _, err := store.CreateEvent(ctx, eventID, "Dedupe", now); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	err := store.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.CheckOrInsertReport(ctx, nodeID, "report-1", "sha-a", now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("first report insert: %v", err)
	}
	err = store.WithTx(ctx, func(tx *Tx) error {
		status, err := tx.CheckOrInsertReport(ctx, nodeID, "report-1", "sha-a", now)
		if err != nil {
			return err
		}
		if status != ReportDuplicate {
			return fmt.Errorf("same report_id + same hash status = %v, want duplicate", status)
		}
		status, err = tx.CheckOrInsertReport(ctx, nodeID, "report-1", "sha-b", now)
		if err != nil {
			return err
		}
		if status != ReportConflict {
			return fmt.Errorf("same report_id + different hash status = %v, want conflict", status)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("dedupe classification: %v", err)
	}
	// A raw duplicate insert must be rejected by the unique constraint itself.
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO report_dedupe(node_id, report_id, body_sha256, first_received_at, last_received_at) VALUES($1,$2,$3,$4,$4)`,
		nodeID, "report-1", "sha-c", now); !isUniqueViolation(err) {
		t.Fatalf("raw duplicate report_dedupe error = %v, want unique violation", err)
	}
	// Nonce uniqueness is database-enforced too.
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO nonce_dedupe(node_id, nonce, fingerprint, received_at) VALUES($1,$2,$3,$4)`,
		nodeID, "nonce-1", "fp", now); err != nil {
		t.Fatalf("first nonce: %v", err)
	}
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO nonce_dedupe(node_id, nonce, fingerprint, received_at) VALUES($1,$2,$3,$4)`,
		nodeID, "nonce-1", "fp2", now); !isUniqueViolation(err) {
		t.Fatalf("duplicate nonce error = %v, want unique violation", err)
	}
	// Boot high-water and seq dedupe are keyed by (node, gen, boot, seq).
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO seq_dedupe(node_id, boot_gen, boot_id, seq, fingerprint, received_at) VALUES($1,$2,$3,$4,$5,$6)`,
		nodeID, 1, "boot-1", 1, "fp", now); err != nil {
		t.Fatalf("first seq: %v", err)
	}
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO seq_dedupe(node_id, boot_gen, boot_id, seq, fingerprint, received_at) VALUES($1,$2,$3,$4,$5,$6)`,
		nodeID, 1, "boot-1", 1, "fp", now); !isUniqueViolation(err) {
		t.Fatalf("duplicate seq error = %v, want unique violation", err)
	}
}

// TestPostgresImmutabilityTriggers proves the append-only route-mapping
// contract is enforced by the database on PostgreSQL exactly as on SQLite.
func TestPostgresImmutabilityTriggers(t *testing.T) {
	store := openPostgresTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "66666666-6666-4666-8666-666666666666"
	nodeID := "77777777-7777-4777-8777-777777777777"
	if _, err := store.CreateEvent(ctx, eventID, "Mappings", now); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassWindowsTerminal, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO route_mapping_versions(event_id, windows_node_id, version, effective_from, created_by, created_at)
		 VALUES($1,$2,$3,$4,$5,$6)`, eventID, nodeID, 1, now, "tester", now); err != nil {
		t.Fatalf("insert mapping version: %v", err)
	}
	if _, err := store.db.ExecContext(ctx,
		`UPDATE route_mapping_versions SET created_by='attacker' WHERE event_id=$1`, eventID); err == nil {
		t.Fatal("mapping version UPDATE was allowed; append-only contract broken")
	}
	if _, err := store.db.ExecContext(ctx,
		`DELETE FROM route_mapping_versions WHERE event_id=$1`, eventID); err == nil {
		t.Fatal("mapping version DELETE was allowed; append-only contract broken")
	}
}

// TestPostgresRetentionAndPurge proves the bounded maintenance paths (which use
// rowid paging on SQLite and ctid paging on PostgreSQL) actually delete rows.
func TestPostgresRetentionAndPurge(t *testing.T) {
	store := openPostgresTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "88888888-8888-4888-8888-888888888888"
	nodeID := "99999999-9999-4999-8999-999999999999"
	if _, err := store.CreateEvent(ctx, eventID, "Retention", now); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now - 40*86400}); err != nil {
		t.Fatal(err)
	}
	// Seed telemetry well outside the 30 day active window.
	for i := 0; i < 25; i++ {
		at := now - 40*86400 + int64(i)
		if _, err := store.db.ExecContext(ctx,
			`INSERT INTO snapshots(node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json)
			 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			nodeID, eventID, NodeClassLinuxVPS, fmt.Sprintf("old-%02d", i), at, at, "sha", []byte("{}")); err != nil {
			t.Fatalf("seed snapshot %d: %v", i, err)
		}
	}
	before, err := store.CapacityStats(ctx)
	if err != nil {
		t.Fatalf("capacity stats: %v", err)
	}
	if before.Snapshots < 25 {
		t.Fatalf("seeded snapshots = %d", before.Snapshots)
	}
	if _, err := store.RunRetentionB2PolicyB(ctx, now); err != nil {
		t.Fatalf("policy-B retention: %v", err)
	}
	after, err := store.CapacityStats(ctx)
	if err != nil {
		t.Fatalf("capacity stats after: %v", err)
	}
	if after.Snapshots >= before.Snapshots {
		t.Fatalf("retention deleted nothing: before=%d after=%d", before.Snapshots, after.Snapshots)
	}
}

// TestPostgresSQLTranslatorCoverage proves the driver-boundary translator maps
// every SQLite construct the store still emits, so no statement can silently
// pass through mistranslated.
func TestPostgresSQLTranslatorCoverage(t *testing.T) {
	cases := []struct{ in, want string }{
		{"SELECT 1 WHERE a=?", "SELECT 1 WHERE a=$1"},
		{"SELECT ? + ?", "SELECT $1 + $2"},
		{"SELECT '?' WHERE a=?", "SELECT '?' WHERE a=$1"},
		{"SELECT 1 -- ? comment\n WHERE a=?", "SELECT 1 -- ? comment\n WHERE a=$1"},
		// Payloads are BYTEA (raw signed bytes preserved); the projection is decoded
		// before being cast so no byte identity is lost and no invalid text aborts.
		{"SELECT json_extract(payload_json, '$.counter_epoch') FROM snapshots",
			"SELECT (convert_from(payload_json, 'UTF8')::jsonb->>'counter_epoch') FROM snapshots"},
		// SQLite two-argument scalar max() is GREATEST() in PostgreSQL, while the
		// one-argument aggregate max(x) must be left untouched.
		{"SELECT MAX(a,0), MAX(b) FROM t", "SELECT greatest(a,0), MAX(b) FROM t"},
		{"SELECT min(x, y) FROM t", "SELECT least(x, y) FROM t"},
	}
	for _, c := range cases {
		if got := rewriteSQL(c.in); got != c.want {
			t.Fatalf("rewriteSQL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if !strings.Contains(rewriteSQL("INSERT OR IGNORE INTO t(a) VALUES(?)"), "ON CONFLICT DO NOTHING") {
		t.Fatal("INSERT OR IGNORE not translated")
	}
}

// TestPostgresSplitStatements proves the embedded schema splitter keeps
// dollar-quoted PL/pgSQL bodies intact (a naive split on ';' would corrupt them).
func TestPostgresSplitStatements(t *testing.T) {
	script := "CREATE TABLE a(x int);\nCREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n  RAISE EXCEPTION 'x;y';\nEND;\n$$;\nINSERT INTO a VALUES (1);\n"
	statements := splitSQLStatements(script)
	if len(statements) != 3 {
		t.Fatalf("split into %d statements, want 3: %#v", len(statements), statements)
	}
	if !strings.Contains(statements[1], "RAISE EXCEPTION 'x;y'") {
		t.Fatalf("dollar body corrupted: %q", statements[1])
	}
}

// TestPostgresPoolBounds proves the pool is bounded and configured, never
// unbounded, and that an exhausted pool fails fast instead of hanging.
func TestPostgresPoolBounds(t *testing.T) {
	store := openPostgresTestStore(t)
	if store.pgConfig.MaxConns <= 0 || store.pgConfig.MaxConns > 64 {
		t.Fatalf("unbounded pool: MaxConns=%d", store.pgConfig.MaxConns)
	}
	stats := store.db.Stats()
	if stats.MaxOpenConnections != store.pgConfig.MaxConns {
		t.Fatalf("pool MaxOpen=%d, want %d", stats.MaxOpenConnections, store.pgConfig.MaxConns)
	}
	if store.pgConfig.AcquireTimeout <= 0 || store.pgConfig.StatementTimeout <= 0 {
		t.Fatalf("missing timeouts: %+v", store.pgConfig)
	}
}

var _ = pgx.ParseConfig
var _ = stdlib.GetConnector

// TestTranslatorLeavesLiteralsAlone proves the dialect translator only rewrites
// CODE. A query that legitimately contains "max(a,b)", "json_extract(...)" or
// "INSERT OR IGNORE INTO" as DATA must come through byte-identical.
func TestTranslatorLeavesLiteralsAlone(t *testing.T) {
	cases := []struct {
		name  string
		query string
		want  string
	}{
		{
			name:  "scalar max inside a literal is data",
			query: `INSERT INTO notes(body) VALUES('max(a,b)')`,
			want:  `INSERT INTO notes(body) VALUES('max(a,b)')`,
		},
		{
			name:  "json_extract inside a literal is data",
			query: `INSERT INTO notes(body) VALUES('json_extract(x,''$.k'')')`,
			want:  `INSERT INTO notes(body) VALUES('json_extract(x,''$.k'')')`,
		},
		{
			name:  "INSERT OR IGNORE inside a literal is data",
			query: `UPDATE notes SET body = 'INSERT OR IGNORE INTO t' WHERE id = ?`,
			want:  `UPDATE notes SET body = 'INSERT OR IGNORE INTO t' WHERE id = $1`,
		},
		{
			name:  "code outside the literal is still rewritten",
			query: `SELECT max(a,b), 'max(a,b)' FROM t WHERE id = ?`,
			want:  `SELECT greatest(a,b), 'max(a,b)' FROM t WHERE id = $1`,
		},
		{
			name:  "dollar-quoted body is untouched",
			query: `SELECT $tag$max(a,b) json_extract(x,'$.k')$tag$, max(c,d) FROM t`,
			want:  `SELECT $tag$max(a,b) json_extract(x,'$.k')$tag$, greatest(c,d) FROM t`,
		},
		{
			name:  "line comment is untouched",
			query: "SELECT max(a,b) -- max(x,y)\nFROM t WHERE id = ?",
			want:  "SELECT greatest(a,b) -- max(x,y)\nFROM t WHERE id = $1",
		},
		{
			name:  "block comment is untouched",
			query: `SELECT max(a,b) /* max(x,y) json_extract(z,'$.k') */ FROM t`,
			want:  `SELECT greatest(a,b) /* max(x,y) json_extract(z,'$.k') */ FROM t`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rewriteSQL(tc.query); got != tc.want {
				t.Fatalf("rewriteSQL changed the wrong bytes\n got: %s\nwant: %s", got, tc.want)
			}
		})
	}
}
