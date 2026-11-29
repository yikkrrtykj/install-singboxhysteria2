//go:build linux || windows || darwin

package center_test

// Temporary diagnostic helper for the PostgreSQL parity work: it surfaces the
// underlying storage error behind a 503 so failures on the new engine are
// actionable instead of opaque. Removed once E0 parity is green.

import (
	"context"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/center"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/protocol"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/schema"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func TestDebugReportStorageError(t *testing.T) {
	st := store.OpenForTestOnly(t)
	schemas, err := schema.Load(contractsDir)
	if err != nil {
		t.Fatalf("schemas: %v", err)
	}
	svc, err := center.NewService(center.ServiceConfig{Store: st, Schemas: schemas})
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	_ = svc
	ctx := context.Background()
	now := int64(1_700_000_000)
	if _, err := st.CreateEvent(ctx, "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa", "Debug", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, store.Node{NodeID: "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb",
		EventID: "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa", NodeClass: store.NodeClassLinuxVPS,
		State: store.NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}
	// Exercise the ingest transaction primitives directly so the raw storage
	// error is visible.
	err = st.WithTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.CheckOrInsertNonce(ctx, "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb", "nonce-debug", "fp", now); err != nil {
			return err
		}
		if _, err := tx.CheckOrInsertReport(ctx, "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb", "report-debug", "sha", now); err != nil {
			return err
		}
		if _, _, err := tx.LoadBoot(ctx, "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ingest primitives failed on %s: %v", st.RuntimeDialect(), err)
	}
	t.Logf("engine=%s primitives ok", st.RuntimeDialect())

	// Full ApplyIngest path with the same primitives plus a snapshot write.
	nodeID := "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
	attempt := protocol.Attempt{Gen: 1, BootID: "boot-debug", Seq: 2, Fingerprint: "fp-debug"}
	_, disposition, err := st.ApplyIngest(ctx, nodeID, attempt, "fp-debug", nil,
		func(tx *store.Tx) (store.ReportDisposition, error) {
			return tx.StoreSnapshotTx(ctx, store.SnapshotRecord{
				NodeID: nodeID, EventID: "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa",
				NodeClass: store.NodeClassLinuxVPS, ReportID: "cccccccc-3333-4333-8333-cccccccccccc",
				CollectedAt: now, ReceivedAt: now + 1, BodySHA256: "sha", Payload: []byte(`{"v":1}`),
			})
		})
	if err != nil {
		t.Fatalf("ApplyIngest failed on %s: %v", st.RuntimeDialect(), err)
	}
	t.Logf("engine=%s ApplyIngest ok disposition=%s", st.RuntimeDialect(), disposition)
}
