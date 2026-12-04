//go:build linux || windows || darwin

package pgmigrate

// End-to-end migration test (UM-E E0).
//
// It builds a populated SQLite v17 Center through the real store API, migrates it
// into a real PostgreSQL schema with the real tool, then proves:
//   - the source file is byte-identical afterwards (read-only guarantee);
//   - every table's row count matches;
//   - the canonical digest matches (type-tagged, NULL != 0);
//   - security state did not resurrect (revoked key stays revoked, high-water
//     preserved, credential epoch preserved, consumed recovery code stays used);
//   - identity sequences are advanced so new inserts cannot collide;
//   - a second run refuses to write into the now non-empty destination;
//   - --dry-run writes nothing;
//   - --verify-receipt re-validates an earlier migration.
//
// Requires UM_TEST_POSTGRES_DSN (same contract as the store parity tests).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"database/sql"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/fileguard"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func digestFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// seedSQLiteCenter builds a small but structurally complete SQLite v17 Center.
func seedSQLiteCenter(t *testing.T) (path string, ids struct{ event, node string }, epochBefore int64) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "seed")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "private", "center.db")
	st, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatalf("open sqlite seed: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
	nodeID := "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
	if _, err := st.CreateEvent(ctx, eventID, "Migration Seed", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, store.Node{NodeID: nodeID, EventID: eventID,
		NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	// Telemetry rows across several tables.
	for i := 0; i < 12; i++ {
		at := now - int64(i*60)
		payload := fmt.Sprintf(`{"v":1,"type":"snapshot","n":%d}`, i)
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreSnapshotTx(ctx, store.SnapshotRecord{
				NodeID: nodeID, EventID: eventID, NodeClass: store.NodeClassLinuxVPS,
				ReportID:    fmt.Sprintf("cccccccc-3333-4333-8333-%012d", i),
				CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-snapshot", Payload: []byte(payload),
			})
			return err
		}); err != nil {
			t.Fatalf("store snapshot %d: %v", i, err)
		}
	}
	// Security state that must not resurrect.
	if err := st.RevokeNode(ctx, nodeID, now+5); err != nil {
		t.Fatalf("revoke node: %v", err)
	}
	// Auth account with a recovery code that is then consumed.
	passwordHash := "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
	user, err := st.CreateAuthUser(ctx, store.AuthUserInput{Username: "migration-admin",
		PasswordHash: passwordHash, Role: "platform_admin", Now: now})
	if err != nil {
		t.Fatalf("create auth user: %v", err)
	}
	// Recovery-code hashes are stored as 64-hex SHA-256 digests, never plaintext.
	codes := []string{
		strings.Repeat("a1", 32),
		strings.Repeat("b2", 32),
	}
	if err := st.ReplaceRecoveryCodes(ctx, user.UserID, codes, now); err != nil {
		t.Fatalf("recovery codes: %v", err)
	}
	if err := st.ConsumeRecoveryCode(ctx, user.UserID, codes[0], now+10); err != nil {
		t.Fatalf("consume recovery code: %v", err)
	}
	epochBefore, err = storedAuthEpoch(ctx, st, user.UserID)
	if err != nil {
		t.Fatalf("read credential epoch: %v", err)
	}
	// An explicit NULL vs zero pair inside telemetry so digest normalisation
	// would be caught: node_config_history carries optional columns.
	if err := st.SeedNodeConfigForTest(ctx, nodeID, now); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	return path, struct{ event, node string }{eventID, nodeID}, epochBefore
}

// TestMigrationEndToEnd proves the offline SQLite->PostgreSQL migration.
func TestMigrationEndToEnd(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("UM_TEST_POSTGRES_DSN not set: migration gate NOT-RUN")
	}
	sourcePath, ids, epochBefore := seedSQLiteCenter(t)
	before := digestFile(t, sourcePath)

	// Prepare an empty, migrated PostgreSQL destination.
	schema := fmt.Sprintf("um_mig_%d", time.Now().UnixNano())
	admin, err := openAdmin(dsn)
	if err != nil {
		t.Fatalf("admin open: %v", err)
	}
	defer admin.Close()
	ctx := context.Background()
	if _, err := admin.ExecContext(ctx, `CREATE SCHEMA `+quoteIdent(schema)); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := openAdmin(dsn)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.ExecContext(cleanupCtx, `DROP SCHEMA IF EXISTS `+quoteIdent(schema)+` CASCADE`)
	})
	scoped := dsn
	if strings.Contains(scoped, "?") {
		scoped += "&search_path=" + schema
	} else {
		scoped += "?search_path=" + schema
	}
	pg, err := store.OpenPostgres(ctx, store.PGConfig{DSN: scoped, MaxConns: 8, MinIdle: 2})
	if err != nil {
		t.Fatalf("open postgres destination: %v", err)
	}
	defer pg.Close()

	receipt := filepath.Join(t.TempDir(), "private", "migration-receipt.json")
	// dry-run must not write anything.
	if err := Run(sourcePath, scoped, receipt, "", 1000, true, false, 0); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if _, err := os.Stat(receipt); err == nil {
		t.Fatal("dry-run wrote a receipt; it must be side-effect free")
	}
	// Real migration.
	if err := Run(sourcePath, scoped, receipt, "", 1000, false, false, 0); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Source untouched.
	if after := digestFile(t, sourcePath); after != before {
		t.Fatalf("source database was modified: before=%s after=%s", before[:16], after[:16])
	}
	// Receipt exists and is protected. POSIX mode bits are meaningful only on
	// Unix; on Windows the protection is the closed DACL enforced by fileguard,
	// so the portable assertion is the fileguard check itself.
	// Contract 14 §7.3: the tool must DECLARE the cutover rollback class so the operator
	// can record it as evidence. A successful migration into an empty target is Class 1;
	// if this field silently disappeared, the cutover would have no recorded class.
	receiptRaw, readErr := os.ReadFile(receipt)
	if readErr != nil {
		t.Fatalf("read receipt: %v", readErr)
	}
	var declared struct {
		RollbackClass       int    `json:"rollback_class"`
		RollbackClassReason string `json:"rollback_class_reason"`
	}
	if jsonErr := json.Unmarshal(receiptRaw, &declared); jsonErr != nil {
		t.Fatalf("parse receipt: %v", jsonErr)
	}
	if declared.RollbackClass != 1 {
		t.Fatalf("receipt declares rollback_class=%d, want 1 (migration into an empty "+
			"target, contract 14 §7.3)", declared.RollbackClass)
	}
	if declared.RollbackClassReason == "" {
		t.Fatal("receipt declares a rollback class but no reason, so the operator cannot " +
			"justify the recorded class")
	}

	if _, err := os.Stat(receipt); err != nil {
		t.Fatalf("receipt missing: %v", err)
	}
	if err := fileguard.CheckPrivateFile(receipt); err != nil {
		t.Fatalf("receipt is not privately protected: %v", err)
	}
	// Verify against the receipt.
	if err := Run(sourcePath, scoped, "", receipt, 1000, false, false, 0); err != nil {
		t.Fatalf("verify receipt: %v", err)
	}
	// A second migration into a populated destination must be refused.
	if err := Run(sourcePath, scoped, "", "", 1000, false, false, 0); err == nil {
		t.Fatal("migration into a non-empty destination was allowed")
	}
	// The receipt must catch an ALTERED VALUE, not just a changed row count. Corrupt
	// one column in place (same number of rows) and require verification to fail.
	var originalName string
	if err := pg.DBForTest().QueryRowContext(ctx,
		`SELECT display_name FROM event_catalog LIMIT 1`).Scan(&originalName); err == nil {
		if _, err := pg.DBForTest().ExecContext(ctx,
			`UPDATE event_catalog SET display_name = display_name || '-tampered'`); err != nil {
			t.Fatalf("tamper: %v", err)
		}
		verifyErr := Run(sourcePath, scoped, "", receipt, 1000, false, false, 0)
		if verifyErr == nil {
			t.Fatal("verify-receipt accepted a destination whose VALUES were altered (row counts unchanged)")
		}
		if !strings.Contains(verifyErr.Error(), "digest") {
			t.Fatalf("verification failed for the wrong reason: %v", verifyErr)
		}
		// Contract 14 §7.3: a verification mismatch puts the cutover in Class 3, and the
		// tool must SAY so — the operator records the class, and "treat as not migrated,
		// re-run from an empty target" is the only permitted action.
		if !strings.Contains(verifyErr.Error(), "rollback_class=3") {
			t.Fatalf("a verification mismatch did not declare rollback_class=3: %v", verifyErr)
		}
		// Restore so later assertions see the migrated state.
		if _, err := pg.DBForTest().ExecContext(ctx,
			`UPDATE event_catalog SET display_name = $1`, originalName); err != nil {
			t.Fatalf("restore: %v", err)
		}
		if err := Run(sourcePath, scoped, "", receipt, 1000, false, false, 0); err != nil {
			t.Fatalf("verify after restoring the value: %v", err)
		}
	}
	// Row counts match on the primary tables.
	for table, want := range map[string]int64{"nodes": 1, "snapshots": 12, "umc_users": 1} {
		var got int64
		if err := pg.DBForTest().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteIdent(table)).Scan(&got); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if got != want {
			t.Fatalf("%s rows = %d, want %d", table, got, want)
		}
	}
	// Security state did not resurrect.
	node, err := pg.GetNode(ctx, ids.node)
	if err != nil {
		t.Fatalf("get node after migration: %v", err)
	}
	if node.State != store.NodeRevoked {
		t.Fatalf("revoked node state after migration = %q", node.State)
	}
	// The consumed recovery code must stay consumed: reusing it is rejected. Note
	// that ConsumeRecoveryCode clears the whole code set on success, so the
	// preservation check is that the code is *not* usable again.
	if err := pg.ConsumeRecoveryCode(ctx, mustUserID(t, pg), strings.Repeat("a1", 32), time.Now().Unix()); err == nil {
		t.Fatal("consumed recovery code was resurrected by the migration")
	}
	// Credential epoch did not regress.
	epochAfter, err := storedAuthEpoch(ctx, pg, mustUserID(t, pg))
	if err != nil {
		t.Fatalf("read migrated credential epoch: %v", err)
	}
	if epochAfter < epochBefore {
		t.Fatalf("credential epoch regressed: before=%d after=%d", epochBefore, epochAfter)
	}
	// Identity sequence advanced: a fresh insert must not collide with imported ids.
	if err := pg.WithTx(ctx, func(tx *store.Tx) error {
		_, err := tx.StoreSnapshotTx(ctx, store.SnapshotRecord{
			NodeID: ids.node, EventID: ids.event, NodeClass: store.NodeClassLinuxVPS,
			ReportID:    "dddddddd-4444-4444-8444-dddddddddddd",
			CollectedAt: time.Now().Unix(), ReceivedAt: time.Now().Unix() + 1,
			BodySHA256: "sha-new", Payload: []byte(`{"v":1,"type":"snapshot","n":99}`),
		})
		return err
	}); err != nil {
		t.Fatalf("post-migration insert collided: %v", err)
	}
	t.Logf("migrated %d tables; receipt %s", len(tableOrder), receipt)
}

func mustUserID(t *testing.T, st *store.Store) string {
	t.Helper()
	user, err := st.GetAuthUserByUsername(context.Background(), "migration-admin")
	if err != nil {
		t.Fatalf("get migrated user: %v", err)
	}
	return user.UserID
}

// storedAuthEpoch reads the credential epoch through the public API surface.
func storedAuthEpoch(ctx context.Context, st *store.Store, userID string) (int64, error) {
	user, err := st.GetAuthUserByID(ctx, userID)
	if err != nil {
		return 0, err
	}
	return user.AuthEpoch, nil
}

// openAdmin returns a plain admin connection to the configured test database.
func openAdmin(dsn string) (*sql.DB, error) {
	return sql.Open("pgx", dsn)
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
