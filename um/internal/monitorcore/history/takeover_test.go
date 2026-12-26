package history

// The database-takeover experiment (UM-G2-B §10), executed as eight explicit steps
// against a REAL Python-seeded v5 database.
//
// The fixture is built by the oracle's own schema builders and then filled with
// business rows: samples, a probe row, markers, a CLOSED incident window and a
// three-run journal tail. Go opens that file, reads every projection, writes a marker,
// a probe row and a complete incident lifecycle, and closes. Python then reopens the
// SAME file with the real IncidentHistory and reads what Go wrote -- the rollback
// direction.
//
// What this proves: schema untouched, IDs and timestamps continuous, incident terminal
// state readable by both runtimes, retention/status rows intact, and an unknown schema
// refused WITHOUT modifying the file. What it does not prove: a live service handover
// under concurrent writes (that belongs to the staged cutover).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/probe"
)

const (
	takeoverSeedEpoch  = 1757000000.0
	takeoverWriteEpoch = 1757000200.0
)

// takeoverRun runs the seeder/verifier and returns its decoded JSON.
func takeoverRun(t *testing.T, python, mode, dir string, args ...string) map[string]any {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("testdata", "seed_takeover.py"))
	if err != nil {
		t.Fatal(err)
	}
	commandArgs := append([]string{script, mode, dir}, args...)
	cmd := exec.Command(python, commandArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("seed_takeover %s: %v\n%s", mode, err, output)
	}
	var decoded map[string]any
	if err := json.Unmarshal(output, &decoded); err != nil {
		t.Fatalf("seeder output: %v\n%s", err, output)
	}
	return decoded
}

// fileDigest is the byte-level identity of the database file.
func fileDigest(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// rawCount reads one decoded map's nested count, failing when absent.
func rawCount(t *testing.T, decoded map[string]any, table string) int {
	t.Helper()
	raw, ok := decoded["raw"].(map[string]any)
	if !ok {
		t.Fatalf("verify has no raw block: %v", decoded)
	}
	value, ok := raw[table].(float64)
	if !ok {
		t.Fatalf("verify has no count for %q: %v", table, raw)
	}
	return int(value)
}

// TestPythonDatabaseTakeoverIsContinuous is the eight-step experiment.
func TestPythonDatabaseTakeoverIsContinuous(t *testing.T) {
	python := pythonPath(t)
	dir := t.TempDir()

	// Step 1: the Python monitor creates real business data.
	seeded := takeoverRun(t, python, "seed", dir)
	dbPath := filepath.Join(dir, DBName)
	seedDigest := fileDigest(t, dbPath)
	if seeded["digest"] != seedDigest {
		t.Fatalf("seeder digest %v != file digest %s", seeded["digest"], seedDigest)
	}

	// Step 2: the Python service is stopped. The seeder subprocess has exited and
	// nothing holds the file.
	// Step 3: a consistency backup, byte-identical to the stopped database.
	backupDir := t.TempDir()
	backupPath := filepath.Join(backupDir, DBName)
	if err := os.WriteFile(backupPath, mustRead(t, dbPath), 0o600); err != nil {
		t.Fatal(err)
	}
	if digest := fileDigest(t, backupPath); digest != seedDigest {
		t.Fatalf("backup digest %s != seed digest %s", digest, seedDigest)
	}
	before := takeoverRun(t, python, "verify", backupDir)
	if before["schema_version"] != "5" {
		t.Fatalf("pre-takeover schema = %v", before["schema_version"])
	}

	// Step 4: Go opens the ORIGINAL database.
	store, err := Open(Options{
		Dir:            dir,
		RunID:          strings.Repeat("e", 32),
		MonitorVersion: "go-takeover",
		Clock:          func() float64 { return takeoverWriteEpoch },
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !store.Health().Enabled {
		t.Fatalf("history refused the Python database: %s",
			store.Health().LastErrorCode)
	}
	t.Cleanup(store.Close)

	// Step 5: read every projection the service needs.
	outcome, markers := store.QueryMarkers(10)
	if outcome != OutcomeOK || len(markers.Markers) != 2 {
		t.Fatalf("markers = %v / %d", outcome, len(markers.Markers))
	}
	if markers.Markers[0]["kind"] != "operator_event" {
		t.Fatalf("marker row = %v", markers.Markers[0])
	}
	outcome, incidents := store.QueryIncidents("closed", 10)
	if outcome != OutcomeOK || len(incidents.Incidents) != 1 {
		t.Fatalf("incidents = %v / %d", outcome, len(incidents.Incidents))
	}
	seedIncidentID, _ := incidents.Incidents[0]["incident_id"].(int64)
	if seedIncidentID == 0 {
		if value, ok := incidents.Incidents[0]["incident_id"].(float64); ok {
			seedIncidentID = int64(value)
		}
	}
	if seedIncidentID != 1 {
		t.Fatalf("seed incident id = %v", incidents.Incidents[0]["incident_id"])
	}
	outcome, detail := store.IncidentDetail(seedIncidentID)
	if outcome != OutcomeOK || detail["state"] != "closed" ||
		detail["category"] != "vps_outbound" {
		t.Fatalf("detail = %v %v", outcome, detail)
	}
	outcome, section := store.EvidenceSection("samples", takeoverSeedEpoch-3600,
		takeoverSeedEpoch+1)
	if outcome != OutcomeOK {
		t.Fatalf("evidence section = %v", outcome)
	}
	rows, _ := section["rows"].([]map[string]any)
	if len(rows) != 3 {
		t.Fatalf("evidence rows = %d", len(rows))
	}
	timeline := store.QueryTimeline(nil, 10)
	if len(timeline.Samples) != 3 || len(timeline.ProbeRows) != 1 {
		t.Fatalf("timeline samples=%d probes=%d", len(timeline.Samples),
			len(timeline.ProbeRows))
	}

	// Step 6: normal new business writes on the taken-over file.
	epoch := takeoverWriteEpoch - 50
	markerOutcome, markerRow := store.RecordMarker("operator_event", &epoch)
	if markerOutcome != OutcomeRecorded || markerRow == nil || markerRow.MarkerID != 3 {
		t.Fatalf("marker write = %v %+v", markerOutcome, markerRow)
	}
	latency := int64(11)
	egressLatency := int64(9)
	// A REAL global unicast address: TEST-NET is refused as a non-global egress.
	ip := "1.1.1.1"
	// The store refuses a cycle whose epoch is not fresh relative to its clock.
	result := probeResultForTest(takeoverWriteEpoch-1, latency, egressLatency, ip)
	if !store.RecordProbeResult(result, "unchanged") {
		t.Fatalf("probe write refused: %s", store.ProbeStatus().LastErrorCode)
	}
	tail := IncidentTail{Category: "vps_outbound",
		LastSignal: takeoverWriteEpoch - 30, ClassifiedEnd: takeoverWriteEpoch - 20,
		Buckets: 2, EvidenceBits: 0, UnknownBits: 0}
	incidentID, opened := store.IncidentOpenWindow(takeoverWriteEpoch-100,
		takeoverWriteEpoch-90, tail)
	if !opened || incidentID < 2 {
		t.Fatalf("incident open = %v id=%d", opened, incidentID)
	}
	if !store.IncidentCloseWindow(incidentID, tail, ClosureCleanBuckets) {
		t.Fatalf("incident close refused: %+v", store.IncidentStatus())
	}

	// Step 7 is implied by the assertions above; the file must be readable by Python
	// only after the Go runtime releases it.
	store.Close()
	if store.Health().Enabled {
		t.Fatal("history still reports enabled after Close")
	}
	after := takeoverRun(t, python, "verify", dir)

	// Step 8: the supported Python runtime reads the Go-written data.
	if after["schema_version"] != "5" {
		t.Fatalf("post-takeover schema = %v", after["schema_version"])
	}
	if after["objects_digest"] != before["objects_digest"] {
		t.Fatalf("schema objects changed: %v -> %v", before["objects_digest"],
			after["objects_digest"])
	}
	if got := rawCount(t, after, "timeline_samples"); got != 3 {
		t.Fatalf("timeline samples = %d, want the Python rows untouched", got)
	}
	if got := rawCount(t, after, "network_probe_samples"); got != 2 {
		t.Fatalf("probe rows = %d, want 1 Python + 1 Go", got)
	}
	if got := rawCount(t, after, "operator_markers"); got != 3 {
		t.Fatalf("markers = %d, want 2 Python + 1 Go", got)
	}
	if got := rawCount(t, after, "incident_windows"); got != 2 {
		t.Fatalf("incidents = %d, want 1 Python + 1 Go", got)
	}
	runtime, _ := after["runtime"].(map[string]any)
	if runtime["enabled"] != true {
		t.Fatalf("python refused the Go database: %v", runtime)
	}
	if runtime["last_error_code"] != nil {
		t.Fatalf("python reports an error on the Go database: %v", runtime)
	}
	incidentIDs, _ := runtime["incidents"].([]any)
	if len(incidentIDs) != 2 {
		t.Fatalf("python incidents = %v", runtime["incidents"])
	}
	markerIDs, _ := runtime["markers"].([]any)
	if len(markerIDs) != 3 {
		t.Fatalf("python markers = %v", runtime["markers"])
	}
	samples, _ := runtime["samples"].([]any)
	if len(samples) != 3 {
		t.Fatalf("python samples = %v", runtime["samples"])
	}
	evidenceRows, _ := runtime["evidence_rows"].(float64)
	if evidenceRows != 3 {
		t.Fatalf("python evidence rows = %v", runtime["evidence_rows"])
	}
	if terminal, _ := runtime["journal_terminal_seq"].(float64); terminal != 3 {
		t.Fatalf("journal terminal = %v, want the seeded continuity", terminal)
	}
	if got := rawCount(t, after, "journal_events"); got != 3 {
		t.Fatalf("journal events = %d, want untouched", got)
	}
}

// TestUnknownSchemaIsRefusedWithoutTouchingTheFile pins fail-closed: a newer schema is
// rejected and the file's bytes are unchanged.
func TestUnknownSchemaIsRefusedWithoutTouchingTheFile(t *testing.T) {
	python := pythonPath(t)
	dir := t.TempDir()
	takeoverRun(t, python, "seed", dir)
	dbPath := filepath.Join(dir, DBName)
	// Bump only the version row: the shape stays valid, the version is unknown.
	takeoverRun(t, python, "bump", dir, "6")
	before := fileDigest(t, dbPath)
	store, err := Open(Options{Dir: dir, RunID: strings.Repeat("d", 32),
		Clock: func() float64 { return takeoverWriteEpoch }})
	if err == nil {
		store.Close()
		t.Fatal("a schema version 6 database was accepted")
	}
	if after := fileDigest(t, dbPath); after != before {
		t.Fatalf("refusal modified the file: %s -> %s", before, after)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// probeResultForTest builds a complete probe cycle result: all four slots with
// latencies and the egress IP, which is the only shape the history writer accepts.
func probeResultForTest(epoch float64, dnsMS, egressMS int64, egressIP string) probe.Result {
	slot := func(latency int64) probe.Slot {
		return probe.Slot{Status: "ok", LatencyMS: &latency, ErrorCode: "NONE"}
	}
	return probe.Result{
		V:       1,
		Epoch:   epoch,
		CycleID: strings.Repeat("b", 32),
		Slots: map[string]probe.Slot{
			"dns":   slot(dnsMS),
			"https": slot(dnsMS - 1),
			"udp":   slot(dnsMS - 2),
			"egress": {Status: "ok", LatencyMS: &egressMS, ErrorCode: "NONE",
				IP: &egressIP},
		},
	}
}
