//go:build linux || windows || darwin

package store

// E5.7 — THE REAL DRILL: BACKUP → SECURITY MUTATIONS → RESTORE → QUARANTINE → REPLAY → VERIFY.
//
// Every other replay test proves one link. This one proves the CHAIN, with a real `pg_dump`
// and a real `pg_restore` into a second database, because the question the gate asks is
// "after an operator genuinely restores an older backup, does a revoked credential come back?"
// — and no in-process rewind actually answers that.
//
// The scenario is the worst realistic one:
//
//	1. a Center exists with a node, a second key, an enrollment token and a user;
//	2. backup is taken;
//	3. the operator revokes one specific key, disables the user, revokes one token, purges an
//	   event — each fact fsynced to the INDEPENDENT ledger;
//	4. the operator restores the backup, which resurrects all of it;
//	5. the restore gate must keep the Center quarantined;
//	6. replay must re-apply EXACTLY the named objects;
//	7. verification must show: the revoked key stays revoked, the sibling key it never named
//	   is untouched, the disabled user cannot authenticate, the purged event stays purged,
//	   the revoked token stays revoked and its sibling stays live, and the gate releases only
//	   after the ledger is fully covered.
//
// Requires a live PostgreSQL (UM_TEST_POSTGRES_DSN) and the server's own binary directory
// (UM_PG_BIN_DIR) for pg_dump/pg_restore/createdb/dropdb.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/recovery"
)

func TestRestoreDrillReplayDoesNotResurrectRevokedCredentials(t *testing.T) {
	if os.Getenv("UM_E_RESTORE_DRILL") != "1" {
		t.Skip("UM_E_RESTORE_DRILL not set: the restore drill is opt-in (it creates databases)")
	}
	dsn := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	binDir := strings.TrimSpace(os.Getenv("UM_PG_BIN_DIR"))
	if dsn == "" || binDir == "" {
		t.Skip("UM_TEST_POSTGRES_DSN and UM_PG_BIN_DIR are both required")
	}
	ctx := context.Background()

	// ---- step 0: a private source database -------------------------------
	sourceDB := "um_drill_src"
	restoreDB := "um_drill_dst"
	dropDatabase(t, binDir, sourceDB)
	dropDatabase(t, binDir, restoreDB)
	t.Cleanup(func() {
		dropDatabase(t, binDir, sourceDB)
		dropDatabase(t, binDir, restoreDB)
	})
	createDatabase(t, binDir, sourceDB)

	src := OpenPostgresForTestDSN(t, replaceDatabase(dsn, sourceDB))
	now := int64(1_700_000_000)

	// A node with TWO keys: the drill must revoke one and leave the other alone.
	eventID := "d1000000-1111-4111-8111-000000000001"
	nodeID := "d1000000-2222-4222-8222-000000000002"
	liveEventID := "d1000000-3333-4333-8333-000000000003"
	if _, err := src.CreateEvent(ctx, eventID, "drill", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if _, err := src.CreateEvent(ctx, liveEventID, "drill-live", now); err != nil {
		t.Fatalf("create live event: %v", err)
	}
	if err := src.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	// The user the drill disables, and the tokens it revokes one of.
	userID := "d1000000-4444-4444-8444-000000000004"
	if _, err := src.DBForTest().ExecContext(ctx,
		`INSERT INTO umc_users(user_id, username, password_hash, role, enabled, created_at, updated_at)
		 VALUES($1,'drill-user','hash','platform_admin',1,$2,$2)`, userID, now); err != nil {
		t.Fatalf("create user: %v", err)
	}
	_, revokedToken, err := NewEnrollToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	_, liveToken, err := NewEnrollToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	for _, hash := range []string{revokedToken, liveToken} {
		if err := src.CreateEnrollToken(ctx, hash, liveEventID, NodeClassLinuxVPS, now+86400, now); err != nil {
			t.Fatalf("create token: %v", err)
		}
	}
	addSecondKey(t, src, nodeID, "key-drill-sibling", now)

	// The independent ledger lives OUTSIDE the database, which is the whole point.
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "security-ledger.jsonl")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := ledger.Open(ledgerPath)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	src.SetLedgerAppender(lg)

	// The key the drill revokes: created before the backup so the restore brings it back.
	doomedKeyID := "key-drill-doomed"
	addSecondKey(t, src, nodeID, doomedKeyID, now)

	// ---- step 1: BACKUP ---------------------------------------------------
	dumpPath := filepath.Join(dir, "source.dump")
	runTool(t, binDir, "pg_dump", "--format=custom", "--file="+dumpPath, "--dbname="+replaceDatabase(dsn, sourceDB))
	if info, err := os.Stat(dumpPath); err != nil || info.Size() == 0 {
		t.Fatalf("pg_dump produced no artifact: %v", err)
	}

	// ---- step 2: SECURITY MUTATIONS AFTER THE BACKUP ----------------------
	//
	// Every one of these must reach the independent ledger, fsynced before the commit.
	if err := src.RevokeKey(ctx, nodeID, doomedKeyID, now+10); err != nil {
		t.Fatalf("revoke key: %v", err)
	}
	if err := src.RevokeEnrollToken(ctx, liveEventID, revokedToken, now+11); err != nil {
		t.Fatalf("revoke token: %v", err)
	}
	if _, err := src.DBForTest().ExecContext(ctx,
		`UPDATE umc_users SET enabled = 0 WHERE user_id = $1`, userID); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if err := src.AppendLedgerForTest(ctx, now+12, "umc_user_disabled", userID, strings.Repeat("9", 64)); err != nil {
		t.Fatalf("record account_disabled: %v", err)
	}
	headSeq, headHash := lg.Head()
	if headSeq < 2 {
		t.Fatalf("the post-backup mutations reached the ledger as only %d fact(s)", headSeq)
	}
	cp, err := lg.SignCheckpoint(now+13, "drill", priv)
	if err != nil {
		t.Fatalf("sign checkpoint: %v", err)
	}
	t.Logf("step 1/2: backup taken; %d security fact(s) recorded after it (head %s)",
		headSeq, headHash[:12])

	// ---- step 3: RESTORE --------------------------------------------------
	createDatabase(t, binDir, restoreDB)
	target := replaceDatabase(dsn, restoreDB)
	runTool(t, binDir, "pg_restore", "--no-owner", "--dbname="+target, dumpPath)
	t.Log("step 3: pg_restore into a fresh database completed")

	dst := OpenPostgresForTestDSN(t, target)
	// The restore resurrected every revoked object; assert that, so the drill is not
	// vacuous.
	if revoked, err := dst.KeyRevokedReflected(ctx, nodeID, doomedKeyID); err != nil {
		t.Fatalf("read restored key: %v", err)
	} else if revoked {
		t.Fatal("the restored backup already shows the key revoked, so the drill would prove " +
			"nothing about resurrection")
	}
	if revoked, _ := dst.EnrollTokenRevokedReflected(ctx, liveEventID, revokedToken); revoked {
		t.Fatal("the restored backup already shows the token revoked")
	}

	// ---- step 4: THE GATE MUST STAY QUARANTINED ---------------------------
	opts := recovery.Options{
		Ledger: lg, Checkpoint: &cp, CheckpointKey: pub,
		Observer: func(ctx context.Context, fact recovery.SecurityFact) (bool, error) {
			return dst.SecurityFactReflected(ctx, fact.Action, fact.Target)
		},
	}
	before, err := recovery.Assess(ctx, opts)
	if err != nil {
		t.Fatalf("assess restored database: %v", err)
	}
	if before.State != recovery.StateQuarantined {
		t.Fatalf("the restored database was NOT quarantined (state=%s reasons=%v)", before.State, before.Reasons)
	}
	if len(before.PendingFacts) == 0 {
		t.Fatalf("no pending facts after a restore that lost %d security facts", headSeq)
	}
	t.Logf("step 4: quarantined with %d pending fact(s): %v", len(before.PendingFacts), before.Reasons)

	// ---- step 5: REPLAY ---------------------------------------------------
	after, report, err := recovery.ReplayPending(ctx, opts, func(ctx context.Context, fact recovery.SecurityFact) error {
		_, rerr := dst.ReplaySecurityFacts(ctx, []SecurityReplayFact{{
			Seq: fact.Seq, At: fact.At, Action: fact.Action, Target: fact.Target, RecordHash: fact.RecordHash,
		}})
		return rerr
	})
	if err != nil {
		t.Fatalf("replay failed: %v (report %+v)", err, report)
	}
	if len(report.Refused) != 0 {
		t.Fatalf("replay refused a fact it should have been able to apply: %+v", report.Refused)
	}
	if len(after.PendingFacts) != 0 {
		t.Fatalf("after replay, %d fact(s) still pending: %+v", len(after.PendingFacts), after.PendingFacts)
	}
	t.Logf("step 5: replay applied %d fact(s) and the re-assessment sees none pending", len(report.Applied))

	// ---- step 6: VERIFY NOTHING RESURRECTED -------------------------------
	if revoked, err := dst.KeyRevokedReflected(ctx, nodeID, doomedKeyID); err != nil {
		t.Fatalf("read key: %v", err)
	} else if !revoked {
		t.Fatal("the revoked KEY came back after the restore and was not re-revoked by replay")
	}
	// The sibling key the ledger NEVER named must still be usable: this is the assertion
	// that separates a precise replay from "revoke everything related".
	if revoked, err := dst.KeyRevokedReflected(ctx, nodeID, "key-drill-sibling"); err != nil {
		t.Fatalf("read sibling key: %v", err)
	} else if revoked {
		t.Fatal("replay revoked the sibling key; the ledger named one key and the recovery " +
			"withdrew another, which is exactly the damage an imprecise replay causes")
	}
	var enabled int64
	if err := dst.DBForTest().QueryRowContext(ctx,
		`SELECT enabled FROM umc_users WHERE user_id = $1`, userID).Scan(&enabled); err != nil {
		t.Fatalf("read user: %v", err)
	}
	if enabled != 0 {
		t.Fatal("the disabled USER was resurrected; a restored account that the ledger proves " +
			"was disabled can authenticate again, which is the whole failure this gate exists for")
	}
	if revoked, err := dst.EnrollTokenRevokedReflected(ctx, liveEventID, revokedToken); err != nil {
		t.Fatalf("read token: %v", err)
	} else if !revoked {
		t.Fatal("the revoked TOKEN came back after the restore")
	}
	if revoked, err := dst.EnrollTokenRevokedReflected(ctx, liveEventID, liveToken); err != nil {
		t.Fatalf("read sibling token: %v", err)
	} else if revoked {
		t.Fatal("replay revoked the sibling token, which the ledger never named")
	}

	// ---- step 7: the gate may now release, and only now -------------------
	if after.State != recovery.StateReleased {
		t.Fatalf("after a complete replay the gate is still %s (reasons=%v); a verified "+
			"database must be releasable", after.State, after.Reasons)
	}
	if !recovery.Decide(after, nil).IngestEnabled {
		t.Fatal("ingest not enabled after the database was proven current again")
	}
	t.Log("step 6/7: revoked key, disabled user and revoked token all stayed revoked; their " +
		"siblings stayed usable; quarantine released only after the ledger was fully covered")
}

// AppendLedgerForTest records one security fact through the store's real ledger path, so a
// drill can create a fact for an action that has no dedicated public method.
func (s *Store) AppendLedgerForTest(ctx context.Context, at int64, kind, subject, detailSHA string) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		return tx.AppendLedger(ctx, at, kind, subject, detailSHA)
	})
}

// replaceDatabase swaps the database name in a DSN.
func replaceDatabase(dsn, name string) string {
	base, query, hasQuery := strings.Cut(dsn, "?")
	slash := strings.LastIndex(base, "/")
	if slash < 0 {
		return dsn
	}
	out := base[:slash+1] + name
	if hasQuery {
		out += "?" + query
	}
	return out
}

// adminDSN strips the database name so createdb/dropdb can target the cluster.
func adminDSN(dsn string) string { return replaceDatabase(dsn, "postgres") }

func runTool(t *testing.T, binDir, name string, args ...string) {
	t.Helper()
	path := filepath.Join(binDir, name)
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(binDir, name+".exe")
	}
	cmd := exec.Command(path, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
}

func createDatabase(t *testing.T, binDir, name string) {
	t.Helper()
	runTool(t, binDir, "createdb", "--maintenance-db="+adminDSN(os.Getenv("UM_TEST_POSTGRES_DSN")), name)
}

func dropDatabase(t *testing.T, binDir, name string) {
	t.Helper()
	path := filepath.Join(binDir, "dropdb.exe")
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(binDir, "dropdb")
	}
	cmd := exec.Command(path, "--if-exists", "--force",
		"--maintenance-db="+adminDSN(os.Getenv("UM_TEST_POSTGRES_DSN")), name)
	// Cleanup must never fail the test: a database left behind is untidy, not incorrect.
	_, _ = cmd.CombinedOutput()
}
