//go:build linux || windows || darwin

package store

// Diagnostic for the purge-confirmation path on PostgreSQL: it exercises the
// store primitives the management purge flow uses and surfaces the raw SQL
// error instead of the sanitised management 500.

import (
	"context"
	"testing"
	"time"
)

func TestDebugPurgeConfirmation(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	eventID := "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
	nodeID := "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
	if _, err := st.CreateEvent(ctx, eventID, "Purge", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	if err := st.ArchiveEvent(ctx, eventID, now+1); err != nil {
		t.Fatalf("archive event: %v", err)
	}
	preview, err := st.PurgePreview(ctx, eventID)
	if err != nil {
		t.Fatalf("purge preview on %s: %v", st.RuntimeDialect(), err)
	}
	t.Logf("preview rows=%d fingerprint=%s", preview.TotalRows, preview.StateFingerprint[:8])
	confirmation, err := st.IssuePurgeConfirmation(ctx, eventID, "admin", preview.StateFingerprint, now+2)
	if err != nil {
		t.Fatalf("issue confirmation on %s: %v", st.RuntimeDialect(), err)
	}
	if err := st.PurgeEventConfirmed(ctx, eventID, "admin", confirmation.ID, true, now+3); err != nil {
		t.Fatalf("purge confirmed on %s: %v", st.RuntimeDialect(), err)
	}
	status, err := st.PurgeStatus(ctx, eventID)
	if err != nil {
		t.Fatalf("purge status on %s: %v", st.RuntimeDialect(), err)
	}
	t.Logf("engine=%s purge completed state=%s", st.RuntimeDialect(), status.State)
}
