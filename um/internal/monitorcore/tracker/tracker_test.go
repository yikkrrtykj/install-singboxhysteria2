package tracker

// Differential tests.
//
// The contract for this package is not "looks reasonable" -- it is "produces
// the same bytes the Python runtime produces". So the tests replay a bounded
// corpus through BOTH runtimes and compare canonical JSON, not a hand-written
// table of expectations that could drift away from the product.
//
//   corpus.json            the bounded, repeatable event corpus (checked in)
//   oracle.py              replays it through the real monitor-v2 tracker
//   snapshots.golden.json  what the oracle said, plus the SHA-256 of the
//                          collector.py that said it
//
// Two tests use those files:
//
//   TestCorpusMatchesGolden          Go vs the checked-in oracle output. Always
//                                    runs, needs no Python, catches regressions
//                                    on every platform in CI.
//   TestCorpusMatchesLiveOracle      Go vs a fresh run of oracle.py, skipped when
//                                    no python3 is on PATH. This is what stops
//                                    the golden from silently rotting, and it
//                                    refuses to run against a stale golden
//                                    (the recorded collector hash must match).
//
// When the Python behaviour changes on purpose, regenerate the golden with
//   python3 testdata/oracle.py --write-golden
// and review the diff -- a changed byte is a product decision, not a formality.

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/internal/corpusdigest"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

type corpusFile struct {
	ClosedTTL float64      `json:"closed_ttl"`
	Interval  float64      `json:"interval"`
	BankedCap int          `json:"banked_cap"`
	Steps     []corpusStep `json:"steps"`
}

type corpusStep struct {
	Name  string      `json:"name"`
	Now   float64     `json:"now"`
	Batch corpusBatch `json:"batch"`
}

type corpusBatch struct {
	Reset  bool          `json:"reset"`
	Events []corpusEvent `json:"events"`
}

type corpusEvent struct {
	Type          string      `json:"type"`
	ID            string      `json:"id"`
	Connection    *corpusConn `json:"connection"`
	UplinkDelta   int64       `json:"uplink_delta"`
	DownlinkDelta int64       `json:"downlink_delta"`
	ClosedAt      int64       `json:"closed_at"`
}

// corpusConn keeps the totals as POINTERS so the decoder preserves field
// presence: an absent uplink_total and an authoritative uplink_total of 0 are
// different facts, and the tracker must be told which one it is holding.
type corpusConn struct {
	ID            string `json:"id"`
	User          string `json:"user"`
	Inbound       string `json:"inbound"`
	InboundType   string `json:"inbound_type"`
	Network       string `json:"network"`
	Source        string `json:"source"`
	Destination   string `json:"destination"`
	CreatedAt     int64  `json:"created_at"`
	ClosedAt      int64  `json:"closed_at"`
	UplinkTotal   *int64 `json:"uplink_total"`
	DownlinkTotal *int64 `json:"downlink_total"`
}

func (c *corpusConn) fields() *ConnFields {
	f := &ConnFields{
		ID: c.ID, User: c.User, Inbound: c.Inbound,
		InboundType: c.InboundType, Network: c.Network,
		Source: c.Source, Destination: c.Destination,
		CreatedAt: c.CreatedAt, ClosedAt: c.ClosedAt,
	}
	if c.UplinkTotal != nil {
		f.UplinkTotal = *c.UplinkTotal
		f.HasUplinkTotal = true
	}
	if c.DownlinkTotal != nil {
		f.DownlinkTotal = *c.DownlinkTotal
		f.HasDownlinkTotal = true
	}
	return f
}

func (e *corpusEvent) event() Event {
	out := Event{
		Type: e.Type, ID: e.ID,
		UplinkDelta: e.UplinkDelta, DownlinkDelta: e.DownlinkDelta,
		ClosedAt: e.ClosedAt,
	}
	if e.Connection != nil {
		out.Connection = e.Connection.fields()
	}
	return out
}

type goldenFile struct {
	Oracle struct {
		Runtime         string `json:"runtime"`
		CollectorSHA256 string `json:"collector_sha256"`
		Python          string `json:"python"`
	} `json:"oracle"`
	Snapshots []goldenSnapshot `json:"snapshots"`
}

type goldenSnapshot struct {
	Name      string  `json:"name"`
	Now       float64 `json:"now"`
	Canonical string  `json:"canonical"`
}

func readCorpus(t *testing.T) corpusFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "corpus.json"))
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var corpus corpusFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&corpus); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	if len(corpus.Steps) == 0 {
		t.Fatal("corpus has no steps -- an empty corpus proves nothing")
	}
	return corpus
}

func readGolden(t *testing.T) goldenFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "snapshots.golden.json"))
	if err != nil {
		t.Fatalf("read golden (run: python3 testdata/oracle.py --write-golden): %v", err)
	}
	var golden goldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	return golden
}

// replayCorpus runs the corpus through the Go tracker and returns the canonical
// encoding of every snapshot, keyed by step name.
func replayCorpus(t *testing.T, corpus corpusFile) []goldenSnapshot {
	t.Helper()
	tr := NewWith(corpus.ClosedTTL, corpus.Interval, corpus.BankedCap)
	out := make([]goldenSnapshot, 0, len(corpus.Steps))
	for _, step := range corpus.Steps {
		batch := Batch{Reset: step.Batch.Reset}
		for i := range step.Batch.Events {
			batch.Events = append(batch.Events, step.Batch.Events[i].event())
		}
		tr.ApplyBatch(batch, step.Now)

		encoded, err := pyval.Encode(tr.Snapshot(step.Now), pyval.Compact)
		if err != nil {
			t.Fatalf("%s: encode snapshot: %v", step.Name, err)
		}
		out = append(out, goldenSnapshot{Name: step.Name, Now: step.Now, Canonical: string(encoded)})
	}
	return out
}

func compareSnapshots(t *testing.T, got, want []goldenSnapshot) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("snapshot count: go=%d oracle=%d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name {
			t.Fatalf("step %d name: go=%q oracle=%q", i, got[i].Name, want[i].Name)
		}
		if got[i].Canonical == want[i].Canonical {
			continue
		}
		t.Errorf("step %q diverges from the Python oracle: %s",
			want[i].Name, firstDifference(got[i].Canonical, want[i].Canonical))
	}
}

// firstDifference renders the byte offset where two encodings part ways, with a
// short window around it. A whole-snapshot dump is unreadable; the offset is
// what tells you which field moved.
func firstDifference(got, want string) string {
	const window = 90
	limit := len(got)
	if len(want) < limit {
		limit = len(want)
	}
	at := 0
	for at < limit && got[at] == want[at] {
		at++
	}
	lo := at - window
	if lo < 0 {
		lo = 0
	}
	clip := func(s string) string {
		hi := at + window
		if hi > len(s) {
			hi = len(s)
		}
		if lo > len(s) {
			lo = len(s)
		}
		return s[lo:hi]
	}
	return "byte " + itoa(at) + "\n  go:     ..." + clip(got) + "...\n  oracle: ..." + clip(want) + "..."
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestCorpusMatchesGolden(t *testing.T) {
	corpus := readCorpus(t)
	golden := readGolden(t)
	if golden.Oracle.Runtime == "" {
		t.Fatal("golden records no oracle runtime -- it was not produced by oracle.py")
	}
	compareSnapshots(t, replayCorpus(t, corpus), golden.Snapshots)
}

// TestCorpusMatchesLiveOracle is the anti-rot test: it re-runs the real Python
// tracker and compares Go against what it says RIGHT NOW. A stale golden fails
// here rather than quietly blessing old behaviour.
func TestCorpusMatchesLiveOracle(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("no python3 on PATH: the live oracle cannot run here (the golden comparison still did)")
	}

	corpus := readCorpus(t)
	golden := readGolden(t)

	// The golden is only meaningful for the collector.py it was recorded from.
	// The package directory is um/internal/monitorcore/tracker, so the
	// repository root is four levels up. A wrong depth here would silently skip
	// the staleness check, so a missing file is a failure, not a shrug.
	collectorPath := filepath.Join("..", "..", "..", "..", "monitor-v2", "collector.py")
	{
		have, digestErr := corpusdigest.SourceDigest(collectorPath)
		if digestErr != nil {
			t.Fatalf("read oracle source at %s: %v", collectorPath, digestErr)
		}
		if have != golden.Oracle.CollectorSHA256 {
			t.Fatalf("golden is stale: it was recorded against collector.py %s but the tree has %s\n"+
				"regenerate with: python3 testdata/oracle.py --write-golden",
				golden.Oracle.CollectorSHA256, have)
		}
	}

	cmd := exec.Command(python, filepath.Join("testdata", "oracle.py"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("run oracle: %v\n%s", err, stderr.String())
	}

	var live goldenFile
	if err := json.Unmarshal(stdout.Bytes(), &live); err != nil {
		t.Fatalf("decode oracle output: %v\n%s", err, stdout.String())
	}
	compareSnapshots(t, replayCorpus(t, corpus), live.Snapshots)
}
