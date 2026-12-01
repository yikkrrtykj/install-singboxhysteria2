//go:build linux || windows || darwin

package management_test

// E6 — the self-monitoring surface must DEGRADE HONESTLY when the database is
// unreachable.
//
// When the disk-pressure ladder work added `database_unavailable`, it was reasoned
// about but never tested: an operator-facing page that silently omits the database
// block when the probe fails would show "no database configured" when the truth is
// "the database is down". That distinction matters during an incident.
//
// This test drives that exact path: a PostgreSQL pool pointed at a database that is
// then made unreachable, and requires an EXPLICIT alarm rather than a quiet omission.

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func TestSystemStatusAlarmsWhenDatabaseIsUnreachable(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("UM_E_DB_DOWN_DSN"))
	if dsn == "" {
		t.Skip("UM_E_DB_DOWN_DSN not set: a PostgreSQL DSN for a database that will be dropped (gate NOT-RUN)")
	}
	ctx := context.Background()

	// Open against the target database, then drop it out from under the pool. The
	// pool's existing connections die and new ones are refused, which is exactly a
	// mid-incident database loss.
	inter := store.OpenPostgresForTestDSN(t, dsn)
	svc, err := management.NewService(inter)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	platform := management.Principal{ID: "platform", Role: management.RolePlatformAdmin}

	// Sanity: while the database IS reachable, the block is present and healthy.
	before, err := svc.SystemStatus(ctx, platform)
	if err != nil {
		t.Fatalf("status before: %v", err)
	}
	if before.Database == nil {
		t.Fatal("sanity: the database block is absent while the database is reachable")
	}

	// Simulate the outage: close the pool so every probe fails, leaving the service
	// pointing at a dead handle — the same observable state as a lost connection.
	if err := inter.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	after, err := svc.SystemStatus(ctx, platform)
	if err != nil {
		// Refusing to render the page at all is also acceptable as long as it is not
		// a silent happy path; but prefer an explicit alarm.
		t.Logf("SystemStatus refused to render during the outage: %v", err)
		return
	}
	// The decisive assertion: an alarm must name the database.
	found := false
	for _, alarm := range after.Alarms {
		if alarm == "database_unavailable" {
			found = true
		}
	}
	if !found {
		t.Fatalf("a database outage produced NO database_unavailable alarm; alarms=%v database_block_present=%t",
			after.Alarms, after.Database != nil)
	}
	// And disk pressure cannot claim a healthy class without a measurement.
	if after.Database == nil && after.DiskPressure.Class == management.DiskPressureNormal {
		t.Fatal("disk pressure reported 'normal' while the database was unreachable")
	}
	t.Logf("outage handled honestly: alarms=%v disk_pressure=%s", after.Alarms, after.DiskPressure.Class)
}
