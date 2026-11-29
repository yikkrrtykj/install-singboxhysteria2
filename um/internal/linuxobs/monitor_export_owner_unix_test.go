//go:build linux || darwin || freebsd || netbsd || openbsd

package linuxobs

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestMonitorExportOwnerGroupModeChecks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX owner/group/mode checks are not enforced on this host")
	}
	if os.Geteuid() == 0 {
		t.Skip("non-root agent boundary rejects euid=0; multi-user root setup runs in source-authorization lab")
	}

	t.Run("wrong owner uid", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "ee"))
		col.MonitorExportOwnerUID++
		assertUnavailableObservation(t, col)
	})

	t.Run("wrong group gid", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "ef"))
		col.MonitorExportGroupGID++
		assertUnavailableObservation(t, col)
	})

	t.Run("file mode mismatch 0600", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		path := setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "eg"))
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		assertUnavailableObservation(t, col)
	})

	t.Run("file group-write 0660 rejected", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		path := setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "e1"))
		if err := os.Chmod(path, 0o660); err != nil {
			t.Fatal(err)
		}
		assertUnavailableObservation(t, col)
	})

	t.Run("file world-readable 0644 rejected", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		path := setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "e2"))
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		assertUnavailableObservation(t, col)
	})

	t.Run("directory group-write 2770 rejected", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("descriptor-relative parent directory mode check is Linux-specific")
		}
		col, _, _, _ := newFakeCollector(t)
		path := setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "e3"))
		dir := filepath.Dir(path)
		if err := os.Chmod(dir, os.ModeSetgid|0o770); err != nil {
			t.Fatal(err)
		}
		assertUnavailableObservation(t, col)
	})

	t.Run("directory missing setgid 0750 rejected", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("descriptor-relative parent directory mode check is Linux-specific")
		}
		col, _, _, _ := newFakeCollector(t)
		path := setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "e4"))
		dir := filepath.Dir(path)
		if err := os.Chmod(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		assertUnavailableObservation(t, col)
	})

	t.Run("directory world-readable 2755 rejected", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("descriptor-relative parent directory mode check is Linux-specific")
		}
		col, _, _, _ := newFakeCollector(t)
		path := setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "e5"))
		dir := filepath.Dir(path)
		if err := os.Chmod(dir, os.ModeSetgid|0o755); err != nil {
			t.Fatal(err)
		}
		assertUnavailableObservation(t, col)
	})

	t.Run("extra supplementary group member rejected", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("group membership check is Linux-specific")
		}
		col, _, _, _ := newFakeCollector(t)
		setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "e6"))
		badGroup := fmt.Sprintf("root:x:0:\nsboxmon-export:x:%d:umagent,intruder\n", col.MonitorExportGroupGID)
		if err := os.WriteFile(col.monitorExportGroupFile, []byte(badGroup), 0o600); err != nil {
			t.Fatal(err)
		}
		assertUnavailableObservation(t, col)
	})

	t.Run("foreign user with export gid as primary group rejected", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("group membership check is Linux-specific")
		}
		col, _, _, _ := newFakeCollector(t)
		setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "e7"))
		badPasswd := fmt.Sprintf(
			"root:x:0:0:root:/root:/bin/sh\numagent:x:%d:%d::/nonexistent:/usr/sbin/nologin\nother:x:%d:%d::/nonexistent:/usr/sbin/nologin\n",
			os.Geteuid(), col.MonitorExportGroupGID, os.Geteuid()+10, col.MonitorExportGroupGID,
		)
		if err := os.WriteFile(col.monitorExportPasswdFile, []byte(badPasswd), 0o600); err != nil {
			t.Fatal(err)
		}
		assertUnavailableObservation(t, col)
	})

	t.Run("symlinked parent directory rejected", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		realDir := makeExportTestDir(t)
		realFile := writeMonitorExportAt(t, realDir, "traffic.json", validMonitorExport(testCollectedAt, 3, "e8"))
		linkDir := filepath.Join(t.TempDir(), "link-export")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		authorizeMonitorExportPath(t, col, realFile)
		col.MonitorExportFile = filepath.Join(linkDir, "traffic.json")
		assertUnavailableObservation(t, col)
	})

	t.Run("FIFO rejected immediately without blocking", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		dir := makeExportTestDir(t)
		fifoPath := filepath.Join(dir, "traffic.json")
		if err := syscall.Mkfifo(fifoPath, 0o640); err != nil {
			t.Skipf("mkfifo unsupported: %v", err)
		}
		if err := os.Chmod(fifoPath, 0o640); err != nil {
			t.Fatal(err)
		}
		authorizeMonitorExportPath(t, col, fifoPath)
		done := make(chan struct{})
		go func() {
			defer close(done)
			assertUnavailableObservation(t, col)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("reading a FIFO export path blocked instead of failing closed immediately")
		}
	})

	t.Run("foreign POSIX ACL rejected", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("POSIX ACL xattr check is Linux-specific")
		}
		// Always verify the binary parser for extended ACLs.
		minimal := make([]byte, 4+3*8)
		binary.LittleEndian.PutUint32(minimal[0:4], 2)
		binary.LittleEndian.PutUint16(minimal[4:6], 0x01)
		binary.LittleEndian.PutUint16(minimal[12:14], 0x04)
		binary.LittleEndian.PutUint16(minimal[20:22], 0x20)
		if isExtendedPOSIXACL(minimal) {
			t.Fatal("minimal 3-entry base ACL falsely flagged as extended")
		}
		extended := make([]byte, 4+4*8)
		copy(extended, minimal)
		binary.LittleEndian.PutUint16(extended[28:30], 0x02) // ACL_USER
		if !isExtendedPOSIXACL(extended) {
			t.Fatal("extended ACL_USER entry not detected")
		}
		// If setfacl is installed and supported by the temp filesystem, verify end-to-end.
		if setfaclPath, err := exec.LookPath("setfacl"); err == nil {
			col, _, _, _ := newFakeCollector(t)
			path := setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt, 3, "e9"))
			cmd := exec.Command(setfaclPath, "-m", "u:nobody:r--", path)
			if out, runErr := cmd.CombinedOutput(); runErr == nil {
				assertUnavailableObservation(t, col)
			} else {
				t.Logf("setfacl not supported on temp fs (%v: %s); binary xattr parser verified above", runErr, string(out))
			}
		}
	})

	t.Run("concurrent atomic replacement never returns partial data", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		dir := makeExportTestDir(t)
		path := writeMonitorExportAt(t, dir, "traffic.json", validMonitorExport(testCollectedAt, 1, "ea"))
		authorizeMonitorExportPath(t, col, path)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seq := int64(2); ; seq++ {
				select {
				case <-stop:
					return
				default:
				}
				raw, err := json.Marshal(validMonitorExport(testCollectedAt, seq, "ea"))
				if err != nil {
					return
				}
				tmp := filepath.Join(dir, fmt.Sprintf(".traffic-export-%d.tmp", seq))
				if err := os.WriteFile(tmp, raw, 0o640); err != nil {
					continue
				}
				_ = os.Chmod(tmp, 0o640)
				_ = os.Rename(tmp, path)
			}
		}()
		for i := 0; i < 40; i++ {
			raw, err := readMonitorExportFileWithIdentity(
				path,
				col.MonitorExportOwnerUID,
				col.MonitorExportGroupGID,
				col.MonitorExportMode,
				col.monitorExportGroupFile,
				col.monitorExportPasswdFile,
			)
			if err != nil {
				close(stop)
				wg.Wait()
				t.Fatalf("read %d during concurrent atomic replacement failed: %v", i, err)
			}
			if _, err := parseMonitorExport(raw); err != nil {
				close(stop)
				wg.Wait()
				t.Fatalf("read %d during concurrent atomic replacement returned invalid/torn export: %v", i, err)
			}
		}
		close(stop)
		wg.Wait()
	})

	t.Run("matching owner group mode directory passes", func(t *testing.T) {
		col, _, _, _ := newFakeCollector(t)
		setAuthorizedMonitorExport(t, col, validMonitorExport(testCollectedAt-2, 3, "eh"))
		rc := reportContext([]string{sourceMonitorExport}, testExpectedTags())
		observation, stage := col.trafficObservationDetailed(rc)
		if stage != "" {
			path := col.MonitorExportFile
			diag := diagnoseMonitorExportWithIdentity(path, col.MonitorExportOwnerUID,
				col.MonitorExportGroupGID, col.MonitorExportMode,
				col.monitorExportGroupFile, col.monitorExportPasswdFile)
			dirMode := "-"
			if info, err := os.Stat(filepath.Dir(path)); err == nil {
				dirMode = info.Mode().String()
			}
			readRaw, readErr := os.ReadFile(path)
			_, parseErr := parseMonitorExport(readRaw)
			preview := string(readRaw)
			if len(preview) > 220 {
				preview = preview[:220]
			}
			t.Fatalf("authorized export rejected at stage %q (diagnosis=%q dirMode=%s bytes=%d readErr=%v parseErr=%v preview=%q)",
				stage, diag.Code, dirMode, len(readRaw), readErr, parseErr, preview)
		}
		if observation.Freshness != "fresh" || observation.Availability != "ok" {
			t.Fatalf("authorized export observation is %s/%s", observation.Freshness, observation.Availability)
		}
	})
}

func TestMonitorExportDropsUnauthorizedEntriesButForwardsAuthorizedSubset(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("non-root agent boundary rejects euid=0")
	}
	col, _, _, _ := newFakeCollector(t)
	export := validMonitorExport(testCollectedAt, 4, "de")
	inbounds := export["inbounds"].([]map[string]any)
	if len(inbounds) < 2 {
		t.Fatalf("fixture has %d inbounds, need >=2", len(inbounds))
	}
	inbounds[0]["inbound_tag"] = "unknown-in"
	setAuthorizedMonitorExport(t, col, export)
	obs := snapshotTraffic(t, col)
	if obs.Freshness != "fresh" || obs.Availability != "partial" {
		t.Fatalf("authorized-subset export rendered as %s/%s", obs.Freshness, obs.Availability)
	}
	for _, entry := range obs.Inbounds {
		if entry.InboundTag == "unknown-in" {
			t.Fatal("unauthorized tag leaked into the report")
		}
	}
}
