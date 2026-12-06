package export

// The export document is a contract with a consumer that is not in this
// repository, so "it looks right" is not a standard. These tests replay the same
// projections through the Python contract and through this package and require
// identical bytes -- and identical refusals, because publishing a document the
// consumer rejects is worse than publishing nothing.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// stderrRecorder is the failure-sink seam for tests.
//
// The writer emits from its own goroutine while the test reads, so the recorder is
// also the synchronisation point: without it the test itself is the data race (the
// race detector reported exactly that, between the closure appending and the test
// reading). It additionally records whether two calls were ever inside the sink at
// the same time, which the writer's logMu must make impossible.
type stderrRecorder struct {
	mu      sync.Mutex
	lines   []string
	active  int
	overlap bool
}

func (r *stderrRecorder) write(line string) {
	r.mu.Lock()
	r.active++
	if r.active > 1 {
		r.overlap = true
	}
	r.mu.Unlock()

	// Widen the window a missing serialisation would need to be observable. A
	// correct writer blocks the second caller here instead of entering the sink.
	time.Sleep(time.Millisecond)

	r.mu.Lock()
	r.lines = append(r.lines, line)
	r.active--
	r.mu.Unlock()
}

func (r *stderrRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

func (r *stderrRecorder) sawOverlap() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.overlap
}

type exportCorpus struct {
	SourceEpoch string       `json:"source_epoch"`
	Cases       []exportCase `json:"cases"`
}

type exportCase struct {
	Name        string         `json:"name"`
	Note        string         `json:"note"`
	Sequence    int64          `json:"sequence"`
	GeneratedAt int64          `json:"generated_at"`
	Projection  projectionJSON `json:"projection"`
	Document    *string        `json:"document"`
	Error       string         `json:"error"`
}

type projectionJSON struct {
	ObservedAt    int64     `json:"observed_at"`
	MonitorStale  bool      `json:"monitor_stale"`
	LastSuccessAt *int64    `json:"monitor_last_success_at"`
	Active        int64     `json:"active_connections"`
	RateWindow    *float64  `json:"rate_window_seconds"`
	Inbounds      []rowJSON `json:"inbounds"`
}

type rowJSON struct {
	Tag        string   `json:"inbound_tag"`
	Kind       string   `json:"kind"`
	Uplink     *int64   `json:"observed_uplink_bytes"`
	Downlink   *int64   `json:"observed_downlink_bytes"`
	UplinkRate *float64 `json:"uplink_observed_rate_bps"`
	DownRate   *float64 `json:"downlink_observed_rate_bps"`
	Active     int64    `json:"active_connections"`
	ObservedAt int64    `json:"observed_at"`
	Quality    string   `json:"quality"`
}

func (p projectionJSON) toTracker() tracker.ExportProjection {
	out := tracker.ExportProjection{
		Facts: tracker.ExportFacts{
			ObservedAt:        p.ObservedAt,
			MonitorStale:      p.MonitorStale,
			LastSuccessAt:     p.LastSuccessAt,
			ActiveConnections: p.Active,
			RateWindowSeconds: p.RateWindow,
		},
	}
	for _, row := range p.Inbounds {
		out.Rows = append(out.Rows, tracker.ExportRow{
			Tag:             row.Tag,
			Kind:            row.Kind,
			UplinkBytes:     row.Uplink,
			DownlinkBytes:   row.Downlink,
			UplinkRateBPS:   row.UplinkRate,
			DownlinkRateBPS: row.DownRate,
			Active:          row.Active,
			ObservedAt:      row.ObservedAt,
			Quality:         row.Quality,
		})
	}
	return out
}

func readExportCorpus(t *testing.T) exportCorpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "exportcases.json"))
	if err != nil {
		t.Fatalf("read corpus (run: python3 testdata/gen_exportcases.py > testdata/exportcases.json): %v", err)
	}
	var corpus exportCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("corpus is empty")
	}
	return corpus
}

// label is the field path a refusal names. The wording after it may differ
// between runtimes; which field was refused may not.
func label(reason string) string {
	// Strip the Go error wrapper so the comparison is about WHICH field was
	// refused, not about which runtime's prefix it arrived behind.
	for _, prefix := range []string{"traffic export document: ", "traffic export configuration: "} {
		reason = strings.TrimPrefix(reason, prefix)
	}
	if before, _, ok := strings.Cut(reason, ":"); ok {
		return strings.TrimSpace(before)
	}
	return strings.TrimSpace(reason)
}

func TestDocumentMatchesPythonContract(t *testing.T) {
	corpus := readExportCorpus(t)
	for _, c := range corpus.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			document, err := BuildDocument(c.Projection.toTracker(), corpus.SourceEpoch, c.Sequence, c.GeneratedAt)

			if c.Document == nil {
				if err == nil {
					t.Fatalf("python refused this projection (%s) but go accepted it", c.Error)
				}
				if got, want := label(err.Error()), label(c.Error); got != want {
					t.Fatalf("refusal names %q, oracle names %q\n  go:     %v\n  oracle: %s",
						got, want, err, c.Error)
				}
				return
			}
			if err != nil {
				t.Fatalf("go refused a projection python published: %v", err)
			}
			payload, err := EncodeDocument(document)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if string(payload) != *c.Document {
				t.Fatalf("document bytes differ\n  go:     %q\n  oracle: %q", string(payload), *c.Document)
			}
		})
	}
}

func TestDocumentKeySetsAreExact(t *testing.T) {
	corpus := readExportCorpus(t)
	// Take the richest published case and prove the key sets are exactly the
	// frozen allow-lists: an added field is a contract change, not a detail.
	var chosen *exportCase
	for i := range corpus.Cases {
		if corpus.Cases[i].Document != nil && len(corpus.Cases[i].Projection.Inbounds) == 2 {
			chosen = &corpus.Cases[i]
			break
		}
	}
	if chosen == nil {
		// NOT a skip. The corpus does have such a case, and a defensive skip here
		// would turn "the corpus lost its richest case" into a green test that
		// checked nothing -- the exact failure mode UM-G1-A spent a round fixing.
		t.Fatal("the corpus lost its two-inbound published case")
	}
	document, err := BuildDocument(chosen.Projection.toTracker(), corpus.SourceEpoch, chosen.Sequence, chosen.GeneratedAt)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	keys := document.O.Keys()
	if len(keys) != len(ExportKeys) {
		t.Fatalf("document has %d keys, want %d", len(keys), len(ExportKeys))
	}
	for _, want := range ExportKeys {
		if document.O.Get(want) == nil {
			t.Fatalf("document is missing %q", want)
		}
	}
	rows := document.O.Get("inbounds")
	if rows == nil || len(rows.A) != 2 {
		t.Fatalf("inbounds = %v", rows)
	}
	for _, row := range rows.A {
		if len(row.O.Keys()) != len(InboundKeys) {
			t.Fatalf("row has %d keys, want %d", len(row.O.Keys()), len(InboundKeys))
		}
		for _, want := range InboundKeys {
			if row.O.Get(want) == nil {
				t.Fatalf("row is missing %q", want)
			}
		}
	}
}

func TestParseInboundSpecs(t *testing.T) {
	good := [][]string{
		{"vless-in:reality"},
		{"vless-in:reality", "hy2-in:hysteria2"},
		{"a:other"},
	}
	for _, values := range good {
		if _, err := ParseInboundSpecs(values); err != nil {
			t.Fatalf("%v rejected: %v", values, err)
		}
	}
	bad := [][]string{
		{},
		{"vless-in"},
		{"vless-in:reality:extra"},
		{"-bad:reality"},
		{"bad tag:reality"},
		{"vless-in:REALITY"},
		{"vless-in:vless"},
		{"vless-in:reality", "vless-in:hysteria2"},
		{"a:other", "b:other", "c:other", "d:other", "e:other", "f:other", "g:other", "h:other", "i:other"},
	}
	for _, values := range bad {
		if _, err := ParseInboundSpecs(values); err == nil {
			t.Fatalf("%v was accepted", values)
		}
	}
}

func TestValidateExportPathRefusesUnsafeTargets(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "traffic.json")
	if _, err := ValidateExportPath(good); err != nil {
		t.Fatalf("absolute path in a real directory rejected: %v", err)
	}
	if _, err := ValidateExportPath("traffic.json"); err == nil {
		t.Fatal("a relative path was accepted")
	}
	if _, err := ValidateExportPath(""); err == nil {
		t.Fatal("an empty path was accepted")
	}
	if _, err := ValidateExportPath(filepath.Join(dir, "missing", "traffic.json")); err == nil {
		t.Fatal("a missing parent directory was accepted (it must never be created)")
	}

	// An existing non-regular file is refused: publishing over a device or a
	// directory is not a supported target.
	if _, err := ValidateExportPath(dir); err == nil {
		t.Fatal("a directory was accepted as the export target")
	}

	if runtime.GOOS != "windows" {
		// Symlinks are the case that matters: the export path is a fixed real
		// path, and a symlink could redirect the write somewhere else.
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(good, link); err == nil {
			if _, err := ValidateExportPath(link); err == nil {
				t.Fatal("a symlinked final path was accepted")
			}
		}
		linkedDir := filepath.Join(dir, "linked")
		if err := os.Symlink(dir, linkedDir); err == nil {
			if _, err := ValidateExportPath(filepath.Join(linkedDir, "traffic.json")); err == nil {
				t.Fatal("a symlinked parent directory was accepted")
			}
		}
	}
}

func TestPrepareRemovesLeftovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic.json")
	if err := os.WriteFile(path, []byte(`{"from":"a previous process"}`), 0o640); err != nil {
		t.Fatalf("seed: %v", err)
	}
	stale := filepath.Join(dir, tempPrefix+"abcd1234"+tempSuffix)
	if err := os.WriteFile(stale, []byte("half written"), 0o600); err != nil {
		t.Fatalf("seed temp: %v", err)
	}
	// A file that merely resembles the temp pattern must survive: only the
	// writer's own prefix+suffix pair is garbage.
	other := filepath.Join(dir, "unrelated.tmp")
	if err := os.WriteFile(other, []byte("keep me"), 0o600); err != nil {
		t.Fatalf("seed other: %v", err)
	}

	writer, err := NewWriter(WriterOptions{
		Path:        path,
		Inbounds:    []tracker.InboundSpec{{Tag: "vless-in", Kind: "reality"}},
		SourceEpoch: "0123456789abcdef0123456789abcdef",
		Clock:       func() float64 { return 1757000030 },
	})
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	if err := writer.Prepare(); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a stale export survived Prepare; it would look fresh")
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("a stale temp file survived Prepare")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("Prepare removed a file it does not own")
	}
}

func TestWriterPublishesAndIncrementsSequence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic.json")
	epoch := "0123456789abcdef0123456789abcdef"
	writer, err := NewWriter(WriterOptions{
		Path:        path,
		Inbounds:    []tracker.InboundSpec{{Tag: "vless-in", Kind: "reality"}},
		SourceEpoch: epoch,
		Clock:       func() float64 { return 1757000030 },
	})
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	if err := writer.Prepare(); err != nil {
		t.Fatalf("prepare: %v", err)
	}

	lastSuccess := int64(1757000028)
	projection := tracker.ExportProjection{
		Facts: tracker.ExportFacts{
			ObservedAt: 1757000029, MonitorStale: false,
			LastSuccessAt: &lastSuccess, ActiveConnections: 1,
		},
		Rows: []tracker.ExportRow{{
			Tag: "vless-in", Kind: "reality",
			UplinkBytes: ptrInt(10), DownlinkBytes: ptrInt(20),
			Active: 1, ObservedAt: 1757000029, Quality: "lower_bound",
		}},
	}

	for i := int64(0); i < 3; i++ {
		if err := writer.Publish(projection, nil); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if !strings.HasSuffix(string(raw), "\n") {
			t.Fatalf("document %d does not end with a newline", i)
		}
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("document %d is not JSON: %v", i, err)
		}
		if got := decoded["sequence"]; got != float64(i) {
			t.Fatalf("sequence = %v, want %d", got, i)
		}
		if got := decoded["source_epoch"]; got != epoch {
			t.Fatalf("source_epoch = %v, want %s", got, epoch)
		}
	}

	if runtime.GOOS != "windows" {
		// 0640 is part of the contract; the local NTFS mount cannot represent it,
		// so this assertion is only meaningful where modes are real.
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if mode := info.Mode().Perm(); mode != finalFileMode {
			t.Fatalf("mode = %04o, want %04o", mode, finalFileMode)
		}
	}

	stats := writer.Stats()
	if stats.Published != 3 || stats.Errors != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	// No temp files may survive a successful publish.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), tempPrefix) {
			t.Fatalf("temp file %q survived publication", entry.Name())
		}
	}
}

// TestDocumentCarriesNoSecretMaterial is the privacy gate as a test rather than as a
// grep. The document is an allow-list of aggregate counters, so it should be
// IMPOSSIBLE for it to carry a credential, an address or a device identity -- and the
// way to know that is to publish a document from a projection built out of hostile
// inputs and look at the bytes.
func TestDocumentCarriesNoSecretMaterial(t *testing.T) {
	epoch := "fedcba9876543210fedcba9876543210"
	lastSuccess := int64(1757000028)
	projection := tracker.ExportProjection{
		Facts: tracker.ExportFacts{
			ObservedAt: 1757000029, MonitorStale: false,
			LastSuccessAt: &lastSuccess, ActiveConnections: 2,
			RateWindowSeconds: ptrFloat(0.5),
		},
		Rows: []tracker.ExportRow{
			{Tag: "vless-in", Kind: "reality", UplinkBytes: ptrInt(1024),
				DownlinkBytes: ptrInt(2048), UplinkRateBPS: ptrFloat(1.5),
				DownlinkRateBPS: ptrFloat(2.5), Active: 1,
				ObservedAt: 1757000029, Quality: "lower_bound"},
			{Tag: "hy2-in", Kind: "hysteria2", UplinkBytes: ptrInt(0),
				DownlinkBytes: ptrInt(0), Active: 1,
				ObservedAt: 1757000029, Quality: "partial"},
		},
	}
	document, err := BuildDocument(projection, epoch, 7, 1757000030)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	raw, err := EncodeDocument(document)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	text := string(raw)
	for _, forbidden := range []string{
		"127.0.0.1", "::1", "0.0.0.0", // any address at all
		"@",                                   // an email or user@host
		"password", "secret", "token", "uuid", // a credential field name
		"device", "user", "email", "source_ip", // an identity field name
	} {
		if strings.Contains(strings.ToLower(text), forbidden) {
			t.Errorf("export document contains %q://n%s", forbidden, text)
		}
	}
	// Exactly one 32-hex string may appear: the source epoch. A second one would be a
	// device id or a token that found its way in.
	var hexRuns []string
	for _, field := range strings.FieldsFunc(text, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) {
		if len(field) == 32 {
			hexRuns = append(hexRuns, field)
		}
	}
	if len(hexRuns) != 1 || hexRuns[0] != epoch {
		t.Errorf("32-hex runs = %v, want exactly the source epoch %s", hexRuns, epoch)
	}
}

func ptrFloat(value float64) *float64 { return &value }

func TestSubmitKeepsOnlyTheNewestPending(t *testing.T) {
	dir := t.TempDir()
	writer, err := NewWriter(WriterOptions{
		Path:        filepath.Join(dir, "traffic.json"),
		Inbounds:    []tracker.InboundSpec{{Tag: "vless-in", Kind: "reality"}},
		SourceEpoch: "0123456789abcdef0123456789abcdef",
		Clock:       func() float64 { return 1757000030 },
	})
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	// No Start(): nothing drains the queue, so the second submit must replace the
	// first instead of growing a backlog.
	first := tracker.ExportProjection{Facts: tracker.ExportFacts{ObservedAt: 1, MonitorStale: true}}
	second := tracker.ExportProjection{Facts: tracker.ExportFacts{ObservedAt: 2, MonitorStale: true}}
	if !writer.Submit(first) {
		t.Fatal("first submit was refused")
	}
	if !writer.Submit(second) {
		t.Fatal("second submit was refused")
	}
	if got := writer.Stats().Dropped; got != 1 {
		t.Fatalf("dropped = %d, want 1", got)
	}
	pending := <-writer.queue
	if pending.Facts.ObservedAt != 2 {
		t.Fatalf("pending projection is observed_at=%d, want the newest (2)", pending.Facts.ObservedAt)
	}
}

func TestWriterFailureDoesNotStopTheWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic.json")
	recorder := &stderrRecorder{}
	writer, err := NewWriter(WriterOptions{
		Path:        path,
		Inbounds:    []tracker.InboundSpec{{Tag: "vless-in", Kind: "reality"}},
		SourceEpoch: "0123456789abcdef0123456789abcdef",
		Clock:       func() float64 { return 1757000030 },
		Stderr:      recorder.write,
	})
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	if err := writer.Prepare(); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if _, err := writer.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer writer.Stop(2 * time.Second)

	// A projection the contract refuses: the writer must count it, log one line
	// without the path or payload, and keep running.
	bad := tracker.ExportProjection{Facts: tracker.ExportFacts{
		ObservedAt: 1757000029, MonitorStale: false, // no last success: refused
	}}
	writer.Submit(bad)

	// recordError counts the error and then emits the line; the two are not
	// atomic with respect to an observer, and the recorder widens that gap on
	// purpose. So wait for BOTH conditions inside one deadline instead of
	// treating the counter as proof that the line is already there -- reading
	// the sink the moment Stats() moves is a race in the test, and -race on a
	// loaded runner lost it.
	var lines []string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if writer.Stats().Errors > 0 {
			if lines = recorder.snapshot(); len(lines) > 0 {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if writer.Stats().Errors == 0 {
		t.Fatal("the refused projection was not counted as an error")
	}
	if !writer.Running() {
		t.Fatal("the writer died on a publish failure")
	}
	if len(lines) == 0 {
		t.Fatal("no rate-limited failure line was emitted")
	}
	if strings.Contains(lines[0], path) {
		t.Fatalf("the failure line leaked the export path: %q", lines[0])
	}
	if strings.Contains(lines[0], "vless") {
		t.Fatalf("the failure line leaked payload: %q", lines[0])
	}
}

// TestWriterSerialisesTheFailureSink pins the concurrency contract recordError now
// documents: the sink is entered by at most one goroutine at a time, and never while
// the writer's state lock is held.
//
// Both halves matter. Concurrent entry is a data race on whatever the operator's sink
// touches; holding mu across the call would let a slow sink block Stats() and
// Submit(), turning a logging stall into a monitor stall.
func TestWriterSerialisesTheFailureSink(t *testing.T) {
	var clockMu sync.Mutex
	now := 1757000000.0
	recorder := &stderrRecorder{}
	writer, err := NewWriter(WriterOptions{
		Path:        filepath.Join(t.TempDir(), "traffic.json"),
		Inbounds:    []tracker.InboundSpec{{Tag: "vless-in", Kind: "reality"}},
		SourceEpoch: "0123456789abcdef0123456789abcdef",
		Clock: func() float64 {
			clockMu.Lock()
			defer clockMu.Unlock()
			// Every call lands in a fresh rate-limit window, so every failure logs
			// and the concurrency window is actually exercised.
			now += errorLogInterval
			return now
		},
		Stderr: recorder.write,
	})
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}

	const callers = 8
	var start sync.WaitGroup
	start.Add(1)
	var done sync.WaitGroup
	for index := 0; index < callers; index++ {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			writer.recordError(&DocumentError{Reason: "refused"})
		}()
	}
	start.Done()
	done.Wait()

	if recorder.sawOverlap() {
		t.Fatal("the failure sink was entered by two goroutines at once")
	}
	if got := len(recorder.snapshot()); got != callers {
		t.Fatalf("emitted %d lines, want %d", got, callers)
	}
	if got := writer.Stats().Errors; got != callers {
		t.Fatalf("counted %d errors, want %d", got, callers)
	}
	// Stats() must remain available while the sink is slow: it takes mu, which the
	// sink path no longer holds.
	if got := writer.Stats().LastError; got != "DocumentError" {
		t.Fatalf("last error = %q, want DocumentError", got)
	}
}

func ptrInt(v int64) *int64 { return &v }
