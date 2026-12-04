//go:build linux || windows || darwin

package store

// E3 — the independent security ledger must actually be PRODUCED.
//
// An independent review found the whole restore-quarantine design was vacuous:
// the file ledger existed, the gate existed, but nothing ever wrote a fact to the
// ledger. These tests prove the producer is real and that the ordering is what the
// durable-ACK contract requires:
//
//	ledger append + fsync  ->  database commit  ->  ACK
//
// so a security change can never be reported unless the authority recorded it.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
)

// recordingAppender captures facts and can be made to fail.
type recordingAppender struct {
	mu    sync.Mutex
	facts []string
	// fail makes every append return an error (simulates a full/read-only disk).
	fail bool
}

func (r *recordingAppender) AppendFact(at int64, kind, subject, detailSHA string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("simulated ledger failure")
	}
	r.facts = append(r.facts, kind+"|"+subject)
	return nil
}

func (r *recordingAppender) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.facts...)
}

// TestNodeRevocationIsWrittenToTheIndependentLedger proves a security mutation
// reaches the file ledger, not only the in-database mirror.
func TestNodeRevocationIsWrittenToTheIndependentLedger(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	eventID := "1e000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "Ledger", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "1e000000-2222-4222-8222-000000000002"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	appender := &recordingAppender{}
	st.SetLedgerAppender(appender)

	if err := st.RevokeNode(ctx, nodeID, now); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	facts := appender.snapshot()
	if len(facts) == 0 {
		t.Fatal("node revocation did NOT reach the independent ledger (the vacuous-gate defect)")
	}
	found := false
	for _, fact := range facts {
		if fact == "node_revoked|"+nodeID {
			found = true
		}
	}
	if !found {
		t.Fatalf("independent ledger facts = %v, want a node_revoked for %s", facts, nodeID)
	}
}

// TestLedgerFailureAbortsTheMutation proves the ordering is fail-closed: if the
// authority cannot record the fact, the database mutation must NOT happen. A
// revocation that silently succeeded while the ledger failed would be exactly the
// state the restore gate cannot detect.
func TestLedgerFailureAbortsTheMutation(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	eventID := "1e000000-3333-4333-8333-000000000003"
	if _, err := st.CreateEvent(ctx, eventID, "LedgerFail", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "1e000000-4444-4444-8444-000000000004"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	appender := &recordingAppender{fail: true}
	st.SetLedgerAppender(appender)

	err := st.RevokeNode(ctx, nodeID, now)
	if err == nil {
		t.Fatal("revocation succeeded even though the independent ledger could not record it")
	}
	if !strings.Contains(err.Error(), "independent security ledger") {
		t.Fatalf("error does not name the ledger: %v", err)
	}
	// The node must still be ACTIVE: the transaction rolled back.
	var state string
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT state FROM nodes WHERE node_id = `+placeholder(1), nodeID).Scan(&state); err != nil {
		t.Fatalf("read node: %v", err)
	}
	if strings.EqualFold(state, "revoked") {
		t.Fatal("node was revoked in the database despite the ledger failure (ordering violated)")
	}
}

// TestRealLedgerReceivesFacts proves the REAL ledger.Ledger satisfies the appender
// and that what it writes can be verified and read back.
func TestRealLedgerReceivesFacts(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	eventID := "1e000000-5555-4555-8555-000000000005"
	if _, err := st.CreateEvent(ctx, eventID, "RealLedger", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "1e000000-6666-4666-8666-000000000006"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	path := testLedgerPath(t)
	real, err := ledger.Open(path)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	st.SetLedgerAppender(real)
	if err := st.RevokeNode(ctx, nodeID, now); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	// Re-open from disk: the fact must be durable and the chain valid.
	reopened, err := ledger.Open(path)
	if err != nil {
		t.Fatalf("reopen ledger: %v", err)
	}
	if err := reopened.Verify(); err != nil {
		t.Fatalf("ledger chain invalid: %v", err)
	}
	seq, head := reopened.Head()
	if seq != 1 {
		t.Fatalf("ledger seq = %d, want 1 (exactly one fact recorded)", seq)
	}
	if head == "" {
		t.Fatal("ledger head is empty")
	}
	records, err := reopened.FindAction(nodeID, "node_revoked", 10)
	if err != nil {
		t.Fatalf("find action: %v", err)
	}
	if len(records) == 0 {
		t.Fatal("the re-opened ledger does not contain the node_revoked fact")
	}
	if records[0].Target != nodeID {
		t.Fatalf("record target = %q, want %q", records[0].Target, nodeID)
	}
}

// placeholder renders the engine's positional placeholder for a test query.
func placeholder(index int) string {
	if TestEngineFromEnv() == TestEnginePostgres {
		return "$" + string(rune('0'+index))
	}
	return "?"
}

func testLedgerPath(t *testing.T) string {
	t.Helper()
	return t.TempDir() + "/security-ledger.jsonl"
}

// TestCreateAuthUserIsAuditedAndRecorded closes the gap the round-27 verification
// found: account creation was the ONE auth mutation that produced neither an audit
// row nor an independent-ledger fact.
func TestCreateAuthUserIsAuditedAndRecorded(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	appender := &recordingAppender{}
	st.SetLedgerAppender(appender)

	if _, err := st.CreateAuthUser(ctx, AuthUserInput{
		Username:     "audited-admin",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
		Role:         "platform_admin",
		Now:          now,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	facts := appender.snapshot()
	found := false
	for _, fact := range facts {
		if strings.HasPrefix(fact, "umc_user_created|") {
			found = true
		}
	}
	if !found {
		t.Fatalf("account creation wrote no ledger fact: %v", facts)
	}
	var audits int
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM admin_audit WHERE action = `+placeholder(1), "umc_user_created").
		Scan(&audits); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if audits == 0 {
		t.Fatal("account creation wrote no audit row")
	}
}
