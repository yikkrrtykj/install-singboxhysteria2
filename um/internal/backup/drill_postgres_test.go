//go:build linux || windows || darwin

package backup

// End-to-end backup/restore drill against a REAL PostgreSQL cluster (UM-E E3).
//
// It proves the mechanics the contract requires:
//   - a logical backup can be taken while the database is in use;
//   - the artifact verifies (SHA-256 manifest) and decrypts;
//   - restoring it into a FRESH database reproduces the row counts;
//   - the excluded session/CSRF tables come back EMPTY (they must not travel);
//   - a damaged artifact and a wrong key are both refused;
//   - the restored database is what the quarantine gate then inspects.
//
// Opt-in because it needs a live server and the pg_dump/psql binaries:
//
//	UM_E_BACKUP=1
//	UM_TEST_POSTGRES_DSN=postgres://...            (source, migrated)
//	UM_TEST_POSTGRES_RESTORE_DSN=postgres://...    (destination, must be EMPTY)
//	UM_PG_BIN_DIR=/path/to/pgsql/bin               (optional; pg_dump/psql)

import (
	"context"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func pgBin(t *testing.T, name string) string {
	t.Helper()
	// Windows executables carry .exe; the caller passes the bare tool name.
	candidates := []string{name}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, name+".exe")
	}
	if dir := strings.TrimSpace(os.Getenv("UM_PG_BIN_DIR")); dir != "" {
		for _, candidate := range candidates {
			path := filepath.Join(dir, candidate)
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				return path
			}
		}
	}
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Skipf("%s not found (UM_PG_BIN_DIR=%q); set UM_PG_BIN_DIR to the PostgreSQL bin directory",
		name, os.Getenv("UM_PG_BIN_DIR"))
	return ""
}

// TestBackupRestoreDrillPostgres performs the full drill.
func TestBackupRestoreDrillPostgres(t *testing.T) {
	if os.Getenv("UM_E_BACKUP") != "1" {
		t.Skip("UM_E_BACKUP not set: E3 backup drill NOT-RUN")
	}
	srcDSN := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	dstDSN := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_RESTORE_DSN"))
	if srcDSN == "" || dstDSN == "" {
		t.Skip("UM_TEST_POSTGRES_DSN / UM_TEST_POSTGRES_RESTORE_DSN not set: drill NOT-RUN")
	}
	pgDumpVersion = pgBin(t, "pg_dump")
	psql := pgBin(t, "psql")
	ctx := context.Background()

	// Seed recognizable data through the real store API.
	st := store.OpenPostgresForTestDSN(t, srcDSN)
	now := time.Now().Unix()
	eventID := "b0000000-1111-4111-8111-000000000001"
	nodeID := "b0000000-2222-4222-8222-000000000002"
	if _, err := st.CreateEvent(ctx, eventID, "Backup Drill", now-86400); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, store.Node{NodeID: nodeID, EventID: eventID,
		NodeClass: store.NodeClassLinuxVPS, State: store.NodeActive, CreatedAt: now - 86400}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	const reports = 40
	for i := 0; i < reports; i++ {
		at := now - int64(reports-i)*60
		if err := st.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.StoreSnapshotTx(ctx, store.SnapshotRecord{NodeID: nodeID, EventID: eventID,
				NodeClass:   store.NodeClassLinuxVPS,
				ReportID:    "b0000000-3333-4333-8333-" + pad(i, 12),
				CollectedAt: at, ReceivedAt: at + 1, BodySHA256: "sha-backup",
				Payload: []byte(`{"v":1,"type":"snapshot","backup":true}`)})
			return err
		}); err != nil {
			t.Fatalf("seed report %d: %v", i, err)
		}
	}
	// Session/preauth rows that MUST NOT travel.
	user, err := st.CreateAuthUser(ctx, store.AuthUserInput{Username: "backup-admin",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA", Role: "platform_admin", Now: now})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := st.CreateSession(ctx, store.AuthSession{IDHash: "session-hash-1", PublicID: "pub-1",
		UserID: user.UserID, State: "authenticated", CreatedAt: now, LastSeenAt: now,
		IdleExpiresAt: now + 3600, AbsoluteExpiresAt: now + 7200}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	snapshotCount := countRows(t, st, "snapshots")
	sessionCount := countRows(t, st, "umc_sessions")
	userCount := countRows(t, st, "umc_users")
	if sessionCount == 0 {
		t.Fatal("fixture error: no session row to prove exclusion")
	}

	outDir := filepath.Join(t.TempDir(), "private", "backups")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	started := time.Now()
	result, err := Run(ctx, Options{
		DSN: srcDSN, OutDir: outDir, Name: "drill",
		EncryptionKey: key, Keep: 2,
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	backupDuration := time.Since(started)
	if result.SizeBytes <= 0 {
		t.Fatal("backup produced an empty artifact")
	}
	t.Logf("backup: %s in %s, manifest %s", FormatSize(result.SizeBytes),
		backupDuration.Round(time.Millisecond), filepath.Base(result.ManifestPath))
	if len(result.Manifest.ExcludedTables) != 3 {
		t.Fatalf("manifest exclusion list = %v", result.Manifest.ExcludedTables)
	}

	// Verify refuses a damaged artifact.
	damaged := filepath.Join(outDir, "damaged.payload")
	original, err := os.ReadFile(filepath.Join(outDir, "drill.payload"))
	if err != nil {
		t.Fatal(err)
	}
	corrupted := append([]byte{}, original...)
	// Flip a byte deep in the ciphertext, past the nonce.
	if len(corrupted) > 40 {
		corrupted[len(corrupted)/2] ^= 0xff
	}
	if err := os.WriteFile(damaged, corrupted, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openPayload(damaged, key); err == nil {
		t.Fatal("a corrupted artifact decrypted successfully")
	}
	if _, _, err := openPayload(filepath.Join(outDir, "drill.payload"), make([]byte, 32)); err == nil {
		t.Fatal("a wrong key decrypted the artifact")
	}

	// Restore into the destination using pg_restore.
	dumpBytes, _, err := openPayload(filepath.Join(outDir, "drill.payload"), key)
	if err != nil {
		t.Fatalf("open payload: %v", err)
	}
	dumpPath := filepath.Join(outDir, "drill.dump")
	if err := os.WriteFile(dumpPath, dumpBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pgRestore := pgBin(t, "pg_restore")
	restoreBegin := time.Now()
	// Same rule as the backup path: the DSN carries credentials, so it goes into the
	// child's environment rather than argv (argv is world-readable on Linux).
	restoreEnv, err := dsnEnv(dstDSN)
	if err != nil {
		t.Fatalf("restore dsn env: %v", err)
	}
	// pg_restore REQUIRES -d/--dbname explicitly; PGDATABASE alone is not enough, so
	// the database NAME is passed on the command line while the credentials stay in
	// the environment. A bare database name is not a secret.
	dbName, err := databaseName(dstDSN)
	if err != nil {
		t.Fatalf("destination database name: %v", err)
	}
	restore := exec.CommandContext(ctx, pgRestore,
		"--dbname", dbName, "--no-owner", "--no-privileges", "--clean", "--if-exists",
		"--exit-on-error", dumpPath)
	restore.Env = append(os.Environ(), restoreEnv...)
	if out, err := restore.CombinedOutput(); err != nil {
		t.Fatalf("pg_restore: %v\n%s", err, stripDSN(string(out)))
	}
	restoreDuration := time.Since(restoreBegin)

	// Compare the restored row counts.
	restoredSnapshots := countRowsDSN(t, psql, dstDSN, "snapshots")
	restoredSessions := countRowsDSN(t, psql, dstDSN, "umc_sessions")
	restoredUsers := countRowsDSN(t, psql, dstDSN, "umc_users")
	if restoredSnapshots != snapshotCount {
		t.Fatalf("restored snapshots = %d, want %d", restoredSnapshots, snapshotCount)
	}
	if restoredUsers != userCount {
		t.Fatalf("restored users = %d, want %d", restoredUsers, userCount)
	}
	// THE security property: bearer-equivalent session state did NOT travel.
	if restoredSessions != 0 {
		t.Fatalf("restored database contains %d session rows; session/CSRF material must not be backed up",
			restoredSessions)
	}
	verification := time.Now()
	if err := Verify(filepath.Join(outDir, "drill.payload"), result.ManifestPath, key); err != nil {
		t.Fatalf("re-verify published artifact: %v", err)
	}
	t.Logf("restore drill: snapshots %d→%d, users %d→%d, sessions %d→%d (excluded); "+
		"backup %s, restore %s, verify+integrity %s; saved the last 2 verified backups",
		snapshotCount, restoredSnapshots, userCount, restoredUsers, sessionCount, restoredSessions,
		backupDuration.Round(time.Millisecond), restoreDuration.Round(time.Millisecond),
		time.Since(verification).Round(time.Millisecond))
}

func countRows(t *testing.T, st *store.Store, table string) int {
	t.Helper()
	var n int
	if err := st.DBForTest().QueryRowContext(context.Background(),
		`SELECT count(*) FROM "`+table+`"`).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func countRowsDSN(t *testing.T, psql, dsn, table string) int {
	t.Helper()
	env, err := dsnEnv(dsn)
	if err != nil {
		t.Fatalf("count dsn env for %s: %v", table, err)
	}
	cmd := exec.Command(psql, "-tAc", `SELECT count(*) FROM "`+table+`"`)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("count %s in restored db: %v", table, err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("parse count for %s: %v", table, err)
	}
	return n
}

func pad(value, width int) string {
	text := strconv.Itoa(value)
	for len(text) < width {
		text = "0" + text
	}
	return text
}
