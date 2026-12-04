//go:build linux || windows || darwin

package management_test

// E3.5 — the archive alarm must reach the OPERATOR-FACING status page, not just the store.
//
// The store probe is proven separately (against a deliberately stalled archiver it reports
// `failing` with `wal_archive_failing`). This test asserts the SECOND half: that
// `SystemStatus` carries the block and appends the alarm, which is what an operator and the
// web dashboard actually read.
//
//	UM_E_ARCHIVE_STATUS_DSN=postgres://...   a cluster whose archiving is deliberately
//	                                        stalled (archive_mode=on + failing command)

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func TestSystemStatusSurfacesWALArchiveHealth(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("UM_E_ARCHIVE_STATUS_DSN"))
	if dsn == "" {
		t.Skip("UM_E_ARCHIVE_STATUS_DSN not set: needs a cluster with archiving stalled")
	}
	ctx := context.Background()
	st := store.OpenPostgresForTestDSN(t, dsn)
	svc, err := management.NewService(st)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	platform := management.Principal{ID: "platform", Role: management.RolePlatformAdmin}
	status, err := svc.SystemStatus(ctx, platform)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.WALArchive == nil {
		t.Fatal("SystemStatus carries no wal_archive block, so the operator cannot see that " +
			"PITR capability is degrading")
	}
	if status.WALArchive.State != "failing" {
		t.Fatalf("wal_archive.state = %q, want failing for a stalled archiver",
			status.WALArchive.State)
	}
	found := false
	for _, alarm := range status.Alarms {
		if alarm == "wal_archive_failing" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the failing archive did not appear in SystemStatus.Alarms: %v", status.Alarms)
	}
	if status.WALArchive.LastFailedWAL == "" {
		t.Fatal("the status does not name the segment at risk")
	}
	t.Logf("status surfaces wal_archive=%s alarm raised, segment %s",
		status.WALArchive.State, status.WALArchive.LastFailedWAL)
}
