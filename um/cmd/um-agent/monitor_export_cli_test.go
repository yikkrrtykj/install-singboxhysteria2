package main

import (
	"flag"
	"testing"
)

func TestMonitorExportAuthParsingFailClosed(t *testing.T) {
	validCases := []struct {
		name  string
		owner string
		group string
		mode  string
		wantU int
		wantG int
		wantM uint32
	}{
		{"standard 0640", "998", "996", "0640", 998, 996, 0o640},
		{"3-digit 640", "1001", "1002", "640", 1001, 1002, 0o640},
		{"max uint32 ids", "4294967295", "4294967295", "0640", 4294967295, 4294967295, 0o640},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			c := commonFlags{
				monitorExportFile:         "/run/singbox-monitor-export/traffic.json",
				monitorExportOwnerUIDText: tc.owner,
				monitorExportGroupGIDText: tc.group,
				monitorExportModeText:     tc.mode,
			}
			u, g, m, err := c.resolveMonitorExportAuth()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if u != tc.wantU || g != tc.wantG || m != tc.wantM {
				t.Fatalf("got (%d,%d,%o) want (%d,%d,%o)", u, g, m, tc.wantU, tc.wantG, tc.wantM)
			}
		})
	}

	invalidCases := []struct {
		name  string
		owner string
		group string
		mode  string
	}{
		{"all missing", "", "", ""},
		{"missing owner", "", "996", "0640"},
		{"missing group", "998", "", "0640"},
		{"missing mode", "998", "996", ""},
		{"root owner 0", "0", "996", "0640"},
		{"root group 0", "998", "0", "0640"},
		{"negative owner", "-1", "996", "0640"},
		{"negative group", "998", "-1", "0640"},
		{"malformed owner", "sboxweb", "996", "0640"},
		{"malformed group", "998", "sboxmon-export", "0640"},
		{"hex owner", "0x3e6", "996", "0640"},
		{"plus sign owner", "+998", "996", "0640"},
		{"overflow owner uint32", "4294967296", "996", "0640"},
		{"overflow group uint32", "998", "4294967296", "0640"},
		{"huge overflow", "99999999999999999999999", "996", "0640"},
		{"group write mode 0660", "998", "996", "0660"},
		{"world read mode 0644", "998", "996", "0644"},
		{"wrong mode 0600", "998", "996", "0600"},
		{"setuid mode 4640", "998", "996", "4640"},
		{"non-octal mode", "998", "996", "0680"},
		{"malformed mode", "998", "996", "rwxr-x---"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Setenv("UM_AGENT_MONITOR_EXPORT_FILE", "/run/singbox-monitor-export/traffic.json")
			t.Setenv("UM_AGENT_MONITOR_EXPORT_OWNER_UID", tc.owner)
			t.Setenv("UM_AGENT_MONITOR_EXPORT_GROUP_GID", tc.group)
			t.Setenv("UM_AGENT_MONITOR_EXPORT_MODE", tc.mode)
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			var c commonFlags
			addCommon(fs, &c)
			if err := fs.Parse(nil); err != nil {
				t.Fatalf("parse flags: %v", err)
			}
			if _, _, _, err := c.resolveMonitorExportAuth(); err == nil {
				t.Fatalf("expected fail-closed auth error for (%q,%q,%q)", tc.owner, tc.group, tc.mode)
			}
		})
	}
}
