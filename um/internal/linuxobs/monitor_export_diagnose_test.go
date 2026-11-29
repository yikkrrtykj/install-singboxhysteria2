package linuxobs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDiagnoseMonitorExportClosedCodes(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		if got := DiagnoseMonitorExport("", 1001, 1001, 0o640); got.Code != MonitorExportDiagDisabled {
			t.Fatalf("code=%q want disabled", got.Code)
		}
	})
	t.Run("path invalid", func(t *testing.T) {
		if got := DiagnoseMonitorExport("relative/traffic.json", 1001, 1001, 0o640); got.Code != MonitorExportDiagPathInvalid {
			t.Fatalf("code=%q want path_invalid", got.Code)
		}
	})
	t.Run("auth config missing is not a skip", func(t *testing.T) {
		absolute := filepath.Join(t.TempDir(), "traffic.json")
		for _, tcCase := range []struct{ owner, group int }{{0, 0}, {0, 1001}, {1001, 0}, {-1, 1001}, {1001, -1}} {
			if got := DiagnoseMonitorExport(absolute, tcCase.owner, tcCase.group, 0o640); got.Code != MonitorExportDiagAuthInvalid {
				t.Fatalf("owner=%d group=%d code=%q want auth_config_invalid", tcCase.owner, tcCase.group, got.Code)
			}
		}
	})
	t.Run("missing file", func(t *testing.T) {
		dir := makeExportTestDir(t)
		path := filepath.Join(dir, "absent.json")
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		uid, gid, ok := monitorExportPOSIXOwner(info)
		if runtime.GOOS == "windows" || !ok {
			uid, gid = 1001, 1001
		}
		if got := DiagnoseMonitorExport(path, int(uid), int(gid), MonitorExportRequiredMode); got.Code != MonitorExportDiagMissing {
			t.Fatalf("code=%q want missing", got.Code)
		}
	})
	t.Run("parse invalid", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		dir := makeExportTestDir(t)
		path := filepath.Join(dir, "export.json")
		if err := os.WriteFile(path, []byte("{not json"), 0o640); err != nil {
			t.Fatal(err)
		}
		setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 1, "aa"))
		os.Remove(path)
		if err := os.WriteFile(path, []byte("{not json"), 0o640); err != nil {
			t.Fatal(err)
		}
		got := DiagnoseMonitorExport(path, col.MonitorExportOwnerUID, col.MonitorExportGroupGID, col.MonitorExportMode)
		if got.Code != MonitorExportDiagParseInvalid {
			t.Fatalf("code=%q want parse_invalid", got.Code)
		}
	})
}

func TestDiagnoseMonitorExportOKOnPOSIX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX owner/group/mode/dir/ACL checks are not enforced on this host")
	}
	if os.Geteuid() == 0 {
		t.Skip("non-root agent boundary rejects euid=0")
	}
	col, _, _, _ := newFakeCollector(t)
	path := setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt-2, 3, "aa"))
	got := DiagnoseMonitorExport(path, col.MonitorExportOwnerUID, col.MonitorExportGroupGID, col.MonitorExportMode)
	if got.Code != MonitorExportDiagOK {
		t.Fatalf("code=%q want ok (inbounds=%d)", got.Code, got.Inbounds)
	}
	if got.Inbounds != 2 || got.SourceEpoch == "" {
		t.Fatalf("unexpected diagnosis payload: %+v", got)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) == 0 {
		t.Fatal("empty diagnosis JSON")
	}
}
