package history

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

const fixtureNow = takeoverSeedEpoch

func fixtureClock() float64 { return fixtureNow }

type businessReport struct {
	Version string                     `json:"version"`
	Rows    map[string]json.RawMessage `json:"rows"`
}

func readBusinessRows(t *testing.T, python, mode, dir string) businessReport {
	t.Helper()
	var report businessReport
	if err := json.Unmarshal(runFixture(t, python, mode, dir), &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func TestHistoricalBusinessRowsSurviveMigration(t *testing.T) {
	python := pythonPath(t)
	for version := 1; version <= 4; version++ {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			dir := t.TempDir()
			runFixture(t, python, "make-with-rows", dir, fmt.Sprint(version))
			before := readBusinessRows(t, python, "rows", dir)
			if before.Version != fmt.Sprint(version) {
				t.Fatalf("unexpected fixture version %s", before.Version)
			}
			required := [][]string{
				{"timeline_samples", "device_protocol_states"},
				{"journal_runs", "journal_events", "journal_ingest_state"},
				{"network_probe_samples"},
				{"incident_windows", "incident_runtime_state"},
			}
			for i, group := range required {
				for _, table := range group {
					rows, present := before.Rows[table]
					if present != (i < version) || present && string(rows) == "[]" {
						t.Fatalf("invalid v%d fixture for %s: %s", version, table, rows)
					}
				}
			}

			store, err := Open(Options{Dir: dir, RunID: "go-migrate", MonitorVersion: "go-migrate", Clock: fixtureClock})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			timeline := store.QueryTimeline(nil, 100)
			if store.Health().Degraded || len(timeline.Samples) != 3 || len(timeline.DeviceStates) != 3 ||
				version >= 3 && len(timeline.ProbeRows) != 1 {
				t.Fatalf("degraded or incomplete timeline: %+v", timeline)
			}
			store.Close()
			// Inspect disk before Python opens the store, since Python also migrates old schemas.
			for _, mode := range []string{"rows", "rollback"} {
				after := readBusinessRows(t, python, mode, dir)
				if after.Version != "5" {
					t.Fatalf("%s: schema %s", mode, after.Version)
				}
				for name, want := range before.Rows {
					if !bytes.Equal(after.Rows[name], want) {
						t.Fatalf("%s: %s changed: got %s, want %s", mode, name, after.Rows[name], want)
					}
				}
			}
			// Move the clock beyond retention. Expired data must disappear, continuity must survive.
			expired, err := Open(Options{Dir: dir, RunID: "expiry", MonitorVersion: "expiry",
				Clock: func() float64 { return fixtureNow + 7*86400 + 1 }})
			if err != nil {
				t.Fatal(err)
			}
			expired.Close()
			after := readBusinessRows(t, python, "rows", dir)
			for _, name := range []string{"timeline_samples", "device_protocol_states", "journal_events", "journal_runs", "network_probe_samples", "incident_windows"} {
				if string(after.Rows[name]) != "[]" {
					t.Fatalf("%s retained expired rows: %s", name, after.Rows[name])
				}
			}
			for _, name := range []string{"journal_ingest_state", "incident_runtime_state"} {
				if want, ok := before.Rows[name]; ok && !bytes.Equal(after.Rows[name], want) {
					t.Fatalf("expiry changed %s", name)
				}
			}
		})
	}
}

func TestUnknownSchemaStillRefusedWithBusinessRows(t *testing.T) {
	python := pythonPath(t)

	for _, claimed := range []string{"6", "0", "-1", "not-a-version"} {
		t.Run("claimed_"+claimed, func(t *testing.T) {
			dir := t.TempDir()
			runFixture(t, python, "make-with-rows", dir, "4")
			// Relabel the version without touching anything else, so the file is a real
			// v4 database with business rows that merely CLAIMS an unsupported version.
			runFixture(t, python, "bump", dir, claimed)

			path := filepath.Join(dir, DBName)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			store, err := Open(Options{Dir: dir, RunID: "go-refuse",
				MonitorVersion: "go-refuse", Clock: fixtureClock})
			if err == nil {
				store.Close()
				t.Fatalf("go accepted a database claiming version %q", claimed)
			}
			if health := store.Health(); health.Enabled {
				t.Fatalf("store reports enabled after refusing version %q", claimed)
			}
			if store.db != nil {
				t.Fatal("a refused open left a database handle behind")
			}

			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(before) != string(after) {
				t.Fatalf("refusing version %q mutated the file", claimed)
			}
		})
	}
}
