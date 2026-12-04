//go:build linux || windows || darwin

package center_test

// CROSS-LAYER integration (UM-E E3).
//
// Round 27 found a production-breaking defect that every unit test missed: the
// independent ledger's vocabulary did not cover the facts the WEB layer emits, so
// wiring the ledger made every auth mutation fail. The lesson is that unit tests on
// each layer cannot catch a broken SEAM between them.
//
// This test exercises a real HTTP server backed by a real store with the appender
// wired, and requires that the security fact produced by the request actually reaches
// the independent ledger. It is the seam-level proof.

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/center"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/schema"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

// seamLedger records facts reaching the independent ledger from a real server path.
type seamLedger struct {
	mu    sync.Mutex
	facts []string
	fail  bool
}

func (s *seamLedger) AppendFact(_ int64, kind, subject, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("seam: simulated ledger failure")
	}
	s.facts = append(s.facts, kind+"|"+subject)
	return nil
}

func (s *seamLedger) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.facts...)
}

// newSeamCenter builds a real Center (real listeners, real store) with the appender
// wired, exactly as production wires it.
func newSeamCenter(t *testing.T, appender store.LedgerAppender) (*center.Server, *store.Store) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "private", "center.db")
	st := openEngineTestStore(t, dbPath)
	st.SetLedgerAppender(appender)
	schemas, err := schema.Load(contractsDir)
	if err != nil {
		t.Fatalf("schemas: %v", err)
	}
	service, err := center.NewService(center.ServiceConfig{Store: st, Schemas: schemas})
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	cfg := center.Config{IngestAddr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0",
		DBPath: dbPath, ContractDir: contractsDir, RateLimitPerSecond: -1}
	srv, err := center.NewServer(cfg, service)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close(); _ = st.Close() })
	return srv, st
}

// TestSeamAdminMutationReachesIndependentLedger proves that with a LIVE Center server
// running and the appender wired the way production wires it, a store-level security
// mutation reaches the independent ledger — and that a ledger failure refuses the
// mutation instead of silently proceeding.
//
// SCOPE, stated precisely: this exercises the store → appender seam under a running
// server. It does NOT drive the HTTP request path into the store; doing that needs an
// authenticated management call, and the NEW-1 class of defect (a web-layer fact kind
// missing from the ledger vocabulary) is covered by the bidirectional
// `internal/ledger/vocabulary_test.go`, which fails if either side gains an unmapped
// kind. Claiming "through the live Center" for this test would overstate it.
func TestSeamAdminMutationReachesIndependentLedger(t *testing.T) {
	appender := &seamLedger{}
	srv, st := newSeamCenter(t, appender)
	ctx := context.Background()
	defer func() {
		stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(stopCtx)
	}()

	// A store-level security mutation performed while the server is up (this is the
	// same call the management layer makes for an event archive).
	now := time.Now().Unix()
	eventID := "5ea00000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "Seam", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.ArchiveEvent(ctx, eventID, now+1); err != nil {
		t.Fatalf("archive event: %v", err)
	}
	eventID2 := "5ea00000-2222-4222-8222-000000000002"
	if _, err := st.CreateEvent(ctx, eventID2, "Seam2", now); err != nil {
		t.Fatalf("create event 2: %v", err)
	}
	facts := appender.snapshot()
	found := false
	for _, fact := range facts {
		if fact == "event_archived|"+eventID {
			found = true
		}
	}
	if !found {
		t.Fatalf("the archive fact never reached the independent ledger through the live Center: %v", facts)
	}

	// And the seam is fail-closed: with the ledger failing, a mutation must be refused.
	// NOTE: creating the event would itself write a fact, so the second event is
	// created BEFORE the failure is switched on.
	appender.fail = true
	if err := st.ArchiveEvent(ctx, eventID2, now+2); err == nil {
		t.Fatal("archive succeeded while the independent ledger was failing (the seam is not fail-closed)")
	}
	var state string
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT state FROM event_catalog WHERE event_id = `+seamPlaceholder(), eventID2).Scan(&state); err != nil {
		t.Fatalf("read event state: %v", err)
	}
	if state == "archived" {
		t.Fatal("the event was archived in the database despite the ledger failure")
	}
}

func seamPlaceholder() string {
	if store.TestEngineFromEnv() == store.TestEnginePostgres {
		return "$1"
	}
	return "?"
}
