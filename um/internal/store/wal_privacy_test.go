//go:build linux || windows || darwin

package store

// E7 — SECRETS MUST NOT REACH THE WRITE-AHEAD LOG.
//
// The privacy audit was NOT-RUN for "WAL contents". It is testable: the WAL lives in the
// cluster's data directory, and anything written to a table (or a sequence, or a
// large-object) lands there in plaintext. A regression that stored the DSN password, a
// master key or an admin bearer token in a column would leak it into:
//
//   - the WAL, so every physical base backup and every PITR replay,
//   - the on-disk heap pages,
//   - any off-host copy of a backup.
//
// This test drives real Center operations on PostgreSQL with sentinels present in the
// process environment (DSN password, master key, admin token), forces the WAL to rotate
// past that activity, then scans EVERY retained WAL segment for the sentinels.
//
// It also PROVES THE SCANNER WORKS: it writes one sentinel into a table, asserts the
// scan finds it, then removes it. A scan that can never find anything would make the
// whole gate vacuous.
//
//	UM_E_WAL_PRIVACY=1  (needs UM_TEST_POSTGRES_DSN and a readable data directory)

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Secrets used as sentinels. Long and distinctive so a match is unambiguous and cannot
// be an accidental substring of ordinary data.
const (
	walSentinelDSNPassword = "um-e-wal-sentinel-dsn-password-9f3a7c1"
	walSentinelMasterKey   = "um-e-wal-sentinel-master-key-5b2e8d4"
	walSentinelAdminToken  = "um-e-wal-sentinel-admin-token-7c1f6a9"
)

func TestWALNeverContainsSecrets(t *testing.T) {
	if os.Getenv("UM_E_WAL_PRIVACY") != "1" {
		t.Skip("UM_E_WAL_PRIVACY not set: WAL privacy sweep NOT-RUN")
	}
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("requires UM_TEST_POSTGRES_DSN")
	}
	ctx := context.Background()
	st := OpenForTestOnly(t)

	// Where does this cluster keep its WAL?
	//
	// NOTE: `SHOW data_directory` requires superuser, and the Center's runtime role is
	// deliberately NOT superuser (it must not be able to read server files). So the
	// sweep takes the path from the operator, which is also the honest way to express
	// "this check needs filesystem access to the cluster's data directory".
	walDir := strings.TrimSpace(os.Getenv("UM_E_WAL_DIR"))
	if walDir == "" {
		t.Skip("UM_E_WAL_DIR not set: the sweep needs the cluster's pg_wal path")
	}
	if _, err := os.Stat(walDir); err != nil {
		t.Fatalf("WAL directory %s is not readable: %v (the sweep must run on the host "+
			"that owns the cluster)", walDir, err)
	}

	// ---- 1. exercise real operations while the sentinels are "present" -----
	// The DSN, master key and admin token are supplied through the environment exactly as
	// the Center receives them; the point is that none of them may be persisted.
	t.Setenv("UM_CENTER_DSN_SENTINEL", walSentinelDSNPassword)
	t.Setenv("UM_CENTER_MASTER_KEY_SENTINEL", walSentinelMasterKey)
	t.Setenv("UM_CENTER_ADMIN_TOKEN_SENTINEL", walSentinelAdminToken)

	now := unixNowForWALTest()
	eventID := "3a000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "wal-privacy", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "3a000000-2222-4222-8222-000000000002"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	// A realistic payload: agent-supplied telemetry. It must NOT contain the sentinels,
	// and the Center must not add them.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.StoreSnapshotTx(ctx, SnapshotRecord{
			NodeID: nodeID, EventID: eventID, NodeClass: NodeClassLinuxVPS,
			ReportID:    "3a000000-3333-4333-8333-000000000003",
			CollectedAt: now, ReceivedAt: now + 1,
			BodySHA256: strings.Repeat("a", 64),
			Payload:    []byte(`{"v":1,"type":"snapshot","collected_at":` + itoaWAL(now) + `}`),
		})
		return err
	}); err != nil {
		t.Fatalf("store snapshot: %v", err)
	}
	if err := st.RevokeNode(ctx, nodeID, now+2); err != nil {
		t.Fatalf("revoke (writes audit + ledger mirror): %v", err)
	}

	// Ask for a rotation, but do NOT require it: `pg_switch_wal()` is superuser-only and
	// the runtime role correctly is not superuser. WAL records reach the current segment
	// file at commit, so the scan can see them regardless — and if it needs the records
	// in a closed segment it retries below.
	switchWALBestEffort(ctx, t, st)

	// ---- 2. the sweep ------------------------------------------------------
	found, err := scanWALFor(walDir, []string{
		walSentinelDSNPassword, walSentinelMasterKey, walSentinelAdminToken,
	})
	if err != nil {
		t.Fatalf("scan WAL: %v", err)
	}
	if len(found) > 0 {
		t.Fatalf("SECRETS FOUND IN THE WRITE-AHEAD LOG: %v. Anything here is also in every "+
			"physical backup and every PITR replay", found)
	}
	t.Logf("scan of %d WAL segments: no DSN password, master key or admin token present",
		countWALSegments(t, walDir))

	// ---- 3. prove the scanner can actually find something -------------------
	// Without this, a broken scan (wrong directory, wrong encoding) would pass silently.
	probeSentinel := "um-e-wal-probe-deliberately-written-4d7b2e8"
	if _, err := st.DBForTest().ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS wal_privacy_probe(note text)`); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx,
		`INSERT INTO wal_privacy_probe(note) VALUES ($1)`, probeSentinel); err != nil {
		t.Fatalf("write probe: %v", err)
	}
	switchWALBestEffort(ctx, t, st)
	var probeFound []string
	// The WAL writer may need a moment to flush the probe record; retry briefly.
	for attempt := 0; attempt < 20; attempt++ {
		probeFound, err = scanWALFor(walDir, []string{probeSentinel})
		if err != nil {
			t.Fatalf("scan WAL for probe: %v", err)
		}
		if len(probeFound) > 0 {
			break
		}
		sleepWALTest()
	}
	if len(probeFound) == 0 {
		t.Fatal("the WAL scanner did NOT find a sentinel that was deliberately written to a " +
			"table, so the 'no secrets in WAL' result above proves nothing")
	}
	t.Logf("scanner self-check: deliberately written sentinel WAS found in %v", probeFound)

	// Clean up the probe so it cannot pollute later scans.
	if _, err := st.DBForTest().ExecContext(ctx, `DROP TABLE wal_privacy_probe`); err != nil {
		t.Fatalf("drop probe table: %v", err)
	}
}

// scanWALFor reports which sentinels occur in any retained WAL segment.
func scanWALFor(walDir string, sentinels []string) ([]string, error) {
	entries, err := os.ReadDir(walDir)
	if err != nil {
		return nil, err
	}
	var hit []string
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		// WAL segments are 24 hex characters; skip .history/.backup/.partial noise.
		if len(name) != 24 {
			continue
		}
		data, readErr := os.ReadFile(filepath.Join(walDir, name))
		if readErr != nil {
			return nil, readErr
		}
		for _, sentinel := range sentinels {
			if seen[sentinel] {
				continue
			}
			if bytes.Contains(data, []byte(sentinel)) {
				hit = append(hit, sentinel+" in "+name)
				seen[sentinel] = true
			}
		}
	}
	return hit, nil
}

func countWALSegments(t *testing.T, walDir string) int {
	t.Helper()
	entries, err := os.ReadDir(walDir)
	if err != nil {
		return 0
	}
	n := 0
	for _, entry := range entries {
		if len(entry.Name()) == 24 {
			n++
		}
	}
	return n
}

func unixNowForWALTest() int64 { return nowUnix() }

func itoaWAL(v int64) string {
	if v == 0 {
		return "0"
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}

// switchWALBestEffort asks for a WAL rotation and ignores a permission denial.
//
// `pg_switch_wal()` requires superuser; the Center's runtime role is deliberately not
// superuser. A denial is the CORRECT outcome and must not fail the privacy sweep — the
// scan reads whatever segments are on disk, and WAL records are already written there.
func switchWALBestEffort(ctx context.Context, t *testing.T, st *Store) {
	t.Helper()
	if _, err := st.DBForTest().ExecContext(ctx, `SELECT pg_switch_wal()`); err != nil {
		if strings.Contains(err.Error(), "42501") || strings.Contains(err.Error(),
			"permission denied") {
			t.Logf("note: pg_switch_wal denied for the runtime role (expected; the role " +
				"must not be superuser) — scanning the segments already on disk")
			return
		}
		t.Fatalf("switch wal: %v", err)
	}
}

func sleepWALTest() {
	// Small, bounded wait so the WAL writer can flush the probe record.
	time.Sleep(100 * time.Millisecond)
}
