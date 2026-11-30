//go:build linux || windows || darwin

package management_test

// E6 self-monitoring contract tests.
//
// The System page must be (a) platform-admin only, (b) bounded — no application
// table scan, (c) free of any credential or SQL text, and (d) honest about
// quarantine and degraded durability.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/management"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func newSystemService(t *testing.T) *management.Service {
	t.Helper()
	st := store.OpenForTestOnly(t)
	svc, err := management.NewService(st)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	return svc
}

func TestSystemStatusIsPlatformAdminOnly(t *testing.T) {
	svc := newSystemService(t)
	ctx := context.Background()
	// viewer and event_admin must be refused; the refusal is ErrForbidden, which
	// the HTTP layer maps to 403 without leaking existence.
	for _, principal := range []management.Principal{
		{ID: "viewer", Role: management.RoleViewer, EventIDs: map[string]bool{"e1": true}},
		{ID: "event-admin", Role: management.RoleEventAdmin, EventIDs: map[string]bool{"e1": true}},
	} {
		if _, err := svc.SystemStatus(ctx, principal); err == nil {
			t.Fatalf("role %s was allowed to read system status", principal.Role)
		}
	}
	platform := management.Principal{ID: "platform", Role: management.RolePlatformAdmin}
	status, err := svc.SystemStatus(ctx, platform)
	if err != nil {
		t.Fatalf("platform admin refused: %v", err)
	}
	if status.Thresholds["disk_warning_percent"] != 70 {
		t.Fatalf("thresholds = %v", status.Thresholds)
	}
	if status.IngestEnabled != true {
		t.Fatalf("a fresh Center without a restore gate must serve: %+v", status.Quarantine)
	}
}

func TestSystemStatusLeaksNoSecrets(t *testing.T) {
	svc := newSystemService(t)
	status, err := svc.SystemStatus(context.Background(),
		management.Principal{ID: "platform", Role: management.RolePlatformAdmin})
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	blob := strings.ToLower(string(raw))
	for _, forbidden := range []string{
		"postgres://", "postgresql://", "password", "secret", "token",
		"select ", "insert ", "update ", "delete ", "dsn",
	} {
		if strings.Contains(blob, forbidden) {
			t.Fatalf("system status leaked %q: %s", forbidden, blob)
		}
	}
}

func TestSystemStatusReportsQuarantine(t *testing.T) {
	svc := newSystemService(t)
	svc.SetQuarantineProvider(func() management.QuarantineState {
		return management.QuarantineState{
			State: "quarantined", Reasons: []string{"pending_security_replay"}, IngestEnabled: false,
		}
	})
	status, err := svc.SystemStatus(context.Background(),
		management.Principal{ID: "platform", Role: management.RolePlatformAdmin})
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.IngestEnabled {
		t.Fatal("quarantined Center reported ingest enabled")
	}
	if status.Quarantine.State != "quarantined" {
		t.Fatalf("quarantine = %+v", status.Quarantine)
	}
	found := false
	for _, alarm := range status.Alarms {
		if alarm == "quarantined" {
			found = true
		}
	}
	if !found {
		t.Fatalf("quarantine alarm missing: %v", status.Alarms)
	}
}

func TestSystemStatusDatabaseBlockOnlyOnPostgres(t *testing.T) {
	svc := newSystemService(t)
	status, err := svc.SystemStatus(context.Background(),
		management.Principal{ID: "platform", Role: management.RolePlatformAdmin})
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	// On the SQLite oracle there must be no Database block at all: reporting one
	// would imply a PostgreSQL cluster that does not exist.
	if store.TestEngineFromEnv() == store.TestEngineSQLite && status.Database != nil {
		t.Fatalf("SQLite runtime reported a PostgreSQL database block: %+v", status.Database)
	}
	if store.TestEngineFromEnv() == store.TestEnginePostgres {
		if status.Database == nil {
			t.Fatal("PostgreSQL runtime did not report a database block")
		}
		if status.Database.Durability["fsync"] != "on" {
			t.Fatalf("durability not reported as verified: %v", status.Database.Durability)
		}
	}
}
