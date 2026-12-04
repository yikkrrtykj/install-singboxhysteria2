//go:build linux || windows || darwin

package store

// E4 crash-recovery evidence harness.
//
// The Center's durability contract is "ACK only after a committed, durable
// transaction". Proving that against a real PostgreSQL cluster requires killing
// the server, not the client: this test writes committed rows, has an external
// process terminate the postmaster with an immediate stop (SIGKILL-equivalent on
// Windows), restarts it, and then proves the rows are still there and the schema
// is intact.
//
// It is opt-in and destructive to the TEST cluster only:
//
//	UM_TEST_POSTGRES_CRASH=1
//	UM_TEST_POSTGRES_CTL="C:\...\pg_ctl.exe"
//	UM_TEST_POSTGRES_DATA="C:\...\pgdata"
//	UM_TEST_POSTGRES_DSN=postgres://...
//
// Without all four variables the test skips and the gate stays NOT-RUN.

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestPostgresCrashRecoveryKeepsCommittedRows proves committed data survives an
// unclean server shutdown.
func TestPostgresCrashRecoveryKeepsCommittedRows(t *testing.T) {
	if strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_CRASH")) != "1" {
		t.Skip("UM_TEST_POSTGRES_CRASH not set: crash-recovery gate NOT-RUN")
	}
	ctl := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_CTL"))
	dataDir := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DATA"))
	dsn := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	if ctl == "" || dataDir == "" || dsn == "" {
		t.Skip("UM_TEST_POSTGRES_CTL/DATA/DSN incomplete: crash-recovery gate NOT-RUN")
	}
	ctx := context.Background()
	store, err := OpenPostgres(ctx, PGConfig{DSN: dsn, MaxConns: 4, MinIdle: 1})
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	now := time.Now().Unix()
	eventID := "crash000-1111-4111-8111-crash0000000"
	nodeID := "crash000-2222-4222-8222-crash0000000"
	// Idempotent seed so a re-run of this test is safe.
	_, _ = store.CreateEvent(ctx, eventID, "Crash Recovery", now)
	_ = store.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now})
	const reports = 25
	for i := 0; i < reports; i++ {
		at := now - int64(i)
		reportID := "crash000-3333-4333-8333-" + padInt(i, 12)
		if err := store.WithTx(ctx, func(tx *Tx) error {
			_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
				NodeClass: NodeClassLinuxVPS, ReportID: reportID, CollectedAt: at, ReceivedAt: at + 1,
				BodySHA256: "sha-crash", Payload: []byte(`{"v":1,"type":"snapshot","crash":true}`)})
			return err
		}); err != nil {
			t.Fatalf("write report %d: %v", i, err)
		}
	}
	// Confirm the rows are visible BEFORE the crash (committed, not pending).
	var before int
	if err := store.db.QueryRowContext(ctx,
		`SELECT count(*) FROM snapshots WHERE node_id = $1`, nodeID).Scan(&before); err != nil {
		t.Fatalf("count before crash: %v", err)
	}
	if before < reports {
		t.Fatalf("committed rows before crash = %d, want >= %d", before, reports)
	}
	_ = store.Close()
	// The postmaster releases its data-directory lock slightly after the last
	// backend exits; wait so pg_ctl stop does not race it.
	time.Sleep(2 * time.Second)

	// Immediate stop: PostgreSQL treats this as an unclean shutdown and must run
	// crash recovery from the WAL on the next start.
	// pg_ctl start launches a DETACHED postmaster that inherits the parent's
	// handles. Using CombinedOutput() here deadlocks on Windows: the child keeps
	// the pipe open, so the copy never sees EOF even though pg_ctl exited. Both
	// commands therefore run with inherited stdio and only their exit status is
	// checked; pg_ctl's own output goes to the server log file.
	// Both pg_ctl invocations write to a FILE, never to the test process's stdout:
	// the postmaster started by `pg_ctl start` is detached and inherits whatever
	// handles it is given, so inheriting os.Stdout would keep the test binary's
	// output pipe open and make `go test` hang after the test itself passed.
	// pg_ctl holds its -l file open on Windows, so the child streams go to a
	// SEPARATE capture file that only this test writes.
	logPath := dataDir + string(os.PathSeparator) + "crash-recovery.log"
	capturePath := dataDir + string(os.PathSeparator) + "crash-recovery-pgctl.log"
	logFile, err := os.OpenFile(capturePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open pg_ctl capture log: %v", err)
	}
	defer logFile.Close()
	stop := exec.Command(ctl, "-D", dataDir, "-m", "immediate", "stop")
	stop.Stdout, stop.Stderr = logFile, logFile
	if err := stop.Run(); err != nil {
		t.Fatalf("pg_ctl immediate stop: %v", err)
	}
	// The restart MUST use the same port and durability settings as the original
	// cluster; pg_ctl otherwise starts on the default 5432 and the test can never
	// reconnect. The options come from the test environment so the harness never
	// guesses.
	options := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_START_OPTS"))
	if options == "" {
		t.Fatal("UM_TEST_POSTGRES_START_OPTS must be set (e.g. \"-p 55432 -c listen_addresses=127.0.0.1\")")
	}
	start := exec.Command(ctl, "-D", dataDir, "-l", logPath, "-o", options, "start")
	start.Stdout, start.Stderr = logFile, logFile
	if err := start.Run(); err != nil {
		t.Fatalf("pg_ctl start: %v", err)
	}
	// Wait for the server to accept connections again (bounded).
	deadline := time.Now().Add(90 * time.Second)
	for {
		probe, probeErr := OpenPostgres(ctx, PGConfig{DSN: dsn, MaxConns: 2, MinIdle: 1})
		if probeErr == nil {
			store = probe
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("postgres did not accept connections after restart: %v", probeErr)
		}
		time.Sleep(2 * time.Second)
	}
	defer store.Close()

	// The committed rows must still be there, and the schema version intact.
	var after int
	if err := store.db.QueryRowContext(ctx,
		`SELECT count(*) FROM snapshots WHERE node_id = $1`, nodeID).Scan(&after); err != nil {
		t.Fatalf("count after recovery: %v", err)
	}
	if after != before {
		t.Fatalf("committed rows lost across crash: before=%d after=%d", before, after)
	}
	version, err := store.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("schema version after recovery: %v", err)
	}
	if version != PostgresSchemaVersion {
		t.Fatalf("schema version after recovery = %d, want %d", version, PostgresSchemaVersion)
	}
	// A new write after recovery must still work (sequences/WAL healthy).
	if err := store.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{NodeID: nodeID, EventID: eventID,
			NodeClass: NodeClassLinuxVPS, ReportID: "crash000-4444-4444-8444-crash0000000",
			CollectedAt: now + 1, ReceivedAt: now + 2, BodySHA256: "sha-crash-after",
			Payload: []byte(`{"v":1,"type":"snapshot","after":true}`)})
		return err
	}); err != nil {
		t.Fatalf("write after recovery: %v", err)
	}
	t.Logf("crash recovery: %d committed snapshots survived an immediate shutdown; schema v%d intact",
		after, version)
}

func padInt(value, width int) string {
	text := ""
	if value == 0 {
		text = "0"
	}
	for v := value; v > 0; v /= 10 {
		text = string(rune('0'+v%10)) + text
	}
	for len(text) < width {
		text = "0" + text
	}
	return text
}
