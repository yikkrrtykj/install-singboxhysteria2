//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/linuxobs"
)

// The B3 release has no supported enablement path for the unproven sing-box
// service.api source. Environment values that used to be an operator assertion
// must not wire a probe or authorize the source.
func TestSourceAuthorizationEnvIsNotAProductionGate(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("synthetic-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UM_AGENT_SINGBOX_API_SECRET_FILE", secret)
	t.Setenv("UM_AGENT_SINGBOX_SOURCE_AUTHORIZED", "1")
	col, err := platformCollector(commonFlags{})
	if err != nil {
		t.Fatalf("ignored env values must not fail startup: %v", err)
	}
	linuxCol, ok := col.(*linuxobs.Collector)
	if !ok {
		t.Fatalf("collector wiring = %#v", col)
	}
	if linuxCol.ServiceAPIProbe != nil || linuxCol.SingBoxSourceAuthorized {
		t.Fatalf("environment values authorized service.api: %#v", linuxCol)
	}
}

func TestMonitorExportFileFlagIsOperatorLocalOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	col, err := platformCollector(commonFlags{
		monitorExportFile:         path,
		monitorExportOwnerUIDText: "998",
		monitorExportGroupGIDText: "996",
		monitorExportModeText:     "0640",
	})
	if err != nil {
		t.Fatalf("valid fixed absolute export path rejected: %v", err)
	}
	linuxCol, ok := col.(*linuxobs.Collector)
	if !ok || linuxCol.MonitorExportFile != path || linuxCol.MonitorExportOwnerUID != 998 ||
		linuxCol.MonitorExportGroupGID != 996 || linuxCol.MonitorExportMode != 0o640 {
		t.Fatalf("monitor export path/auth not wired: %#v", col)
	}
	// Missing or malformed auth env/flags must fail closed on export collection
	// (leaving owner/group/mode unset so linuxobs refuses to read the export)
	// while still allowing platformCollector to start for system/services.
	for _, badAuth := range []commonFlags{
		{monitorExportFile: path},
		{monitorExportFile: path, monitorExportOwnerUIDText: "abc", monitorExportGroupGIDText: "996", monitorExportModeText: "0640"},
		{monitorExportFile: path, monitorExportOwnerUIDText: "0", monitorExportGroupGIDText: "996", monitorExportModeText: "0640"},
		{monitorExportFile: path, monitorExportOwnerUIDText: "998", monitorExportGroupGIDText: "-1", monitorExportModeText: "0640"},
		{monitorExportFile: path, monitorExportOwnerUIDText: "998", monitorExportGroupGIDText: "996", monitorExportModeText: "0660"},
	} {
		c2, err := platformCollector(badAuth)
		if err != nil {
			t.Fatalf("misconfigured export auth must not prevent other sources from starting: %v", err)
		}
		lc2 := c2.(*linuxobs.Collector)
		if lc2.MonitorExportOwnerUID != 0 || lc2.MonitorExportGroupGID != 0 || lc2.MonitorExportMode != 0 {
			t.Fatalf("bad export auth was partially wired instead of failing closed: %#v", lc2)
		}
		if err := linuxobs.ValidateMonitorExportAuth(lc2.MonitorExportOwnerUID, lc2.MonitorExportGroupGID, lc2.MonitorExportMode); err == nil {
			t.Fatal("fail-closed collector unexpectedly passed ValidateMonitorExportAuth")
		}
	}
	// A relative/traversal path is a startup configuration error, never silently
	// ignored or resolved against the working directory.
	for _, bad := range []string{"traffic.json", "sub/../traffic.json", "./traffic.json"} {
		if _, err := platformCollector(commonFlags{monitorExportFile: bad}); err == nil {
			t.Fatalf("invalid monitor export path %q accepted", bad)
		}
	}
}
