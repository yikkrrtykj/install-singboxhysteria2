package journal

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// fakeChild is a journalctl stand-in: a fixed line list and an exit status.
type fakeChild struct {
	lines      []string
	rc         int
	terminated bool
	killed     bool
	waited     bool
}

func (c *fakeChild) Stdout() io.ReadCloser {
	return io.NopCloser(strings.NewReader(strings.Join(c.lines, "\n") + "\n"))
}
func (c *fakeChild) Wait() (int, error) { c.waited = true; return c.rc, nil }
func (c *fakeChild) Terminate()         { c.terminated = true }
func (c *fakeChild) Kill()              { c.killed = true }

// newFixture builds a reader over fresh state/out directories and returns the
// directories plus a hook that installs the next child to be spawned.
func newFixture(t *testing.T) (*Reader, string, string, *[]*fakeChild) {
	t.Helper()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	outDir := filepath.Join(root, "out")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatalf("mkdir out: %v", err)
	}
	children := []*fakeChild{}
	execer := func(argv []string) (Command, error) {
		if len(children) == 0 {
			t.Fatalf("unexpected command: %v", argv)
		}
		child := children[0]
		children = children[1:]
		return child, nil
	}
	reader, err := NewReader(ReaderOptions{
		StateDir: stateDir,
		OutDir:   outDir,
		Unit:     "sing-box.service",
		RunID:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Now:      func() time.Time { return time.Unix(1757000000, 0) },
		Exec:     execer,
	})
	if err != nil {
		t.Fatalf("new reader: %v", err)
	}
	return reader, stateDir, outDir, &children
}

// seedCommitted writes a settled committed state at seq 0.
func seedCommitted(t *testing.T, stateDir string) Committed {
	t.Helper()
	committed := Committed{
		Seq: 0, Epoch: 1, Boundary: BoundaryColdStart,
		Source: Source{Mode: "cursor", Value: "s=seed;i=1"},
	}
	if err := WriteCommitted(stateDir, committed, "seed"); err != nil {
		t.Fatalf("seed committed: %v", err)
	}
	return committed
}

// entry renders one journald json line.
func entry(cursor, message string, priority any, micros int64) string {
	obj := map[string]any{
		"__CURSOR":             cursor,
		"__REALTIME_TIMESTAMP": json.Number(formatInt(micros)),
		"MESSAGE":              message,
	}
	if priority != nil {
		obj["PRIORITY"] = priority
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func TestReaderCommitsOneWindow(t *testing.T) {
	reader, stateDir, outDir, children := newFixture(t)
	seedCommitted(t, stateDir)
	*children = append(*children, &fakeChild{rc: 0, lines: []string{
		entry("s=a;i=1", "ERROR failed to dial tcp 1.2.3.4:443: i/o timeout", "3", 1757000001000000),
		entry("s=a;i=2", "ERROR vless-in: no such host", "3", 1757000002000000),
		entry("s=a;i=3", "INFO ignored noise", "6", 1757000003000000),
	}})

	outcome, err := reader.RunCycle()
	if err != nil {
		t.Fatalf("run cycle: %v", err)
	}
	if outcome != OutcomeCommitted {
		t.Fatalf("outcome = %q, want committed", outcome)
	}
	committed, ok, err := LoadCommitted(stateDir)
	if err != nil || !ok {
		t.Fatalf("load committed: ok=%v err=%v", ok, err)
	}
	if committed.Seq != 1 || committed.Epoch != 1 {
		t.Fatalf("committed = %+v, want seq 1 epoch 1", committed)
	}
	if committed.Boundary != BoundaryNone {
		t.Fatalf("boundary = %q, want NONE (step-4 clears it)", committed.Boundary)
	}
	if committed.Source.Mode != "cursor" || committed.Source.Value != "s=a;i=3" {
		t.Fatalf("source = %+v, want the LAST PROCESSED cursor", committed.Source)
	}
	if _, ok, _ := LoadPending(stateDir); ok {
		t.Fatal("pending was not settled")
	}
	body, err := os.ReadFile(filepath.Join(outDir, EVFilename(1)))
	if err != nil {
		t.Fatalf("read exchange file: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("exchange file has %d lines, want header + 2 records: %q", len(lines), string(body))
	}
	header, ok := DecodeJSONObject(lines[0])
	if !ok || !ValidateHeader(header) {
		t.Fatalf("exchange header invalid: %q", lines[0])
	}
	if got, _ := asInt(header["lines"]); got != 3 {
		t.Fatalf("header lines = %d, want 3", got)
	}
	if got, _ := asInt(header["info_dropped"]); got != 1 {
		t.Fatalf("header info_dropped = %d, want 1", got)
	}
	for _, line := range lines[1:] {
		obj, ok := DecodeJSONObject(line)
		if !ok || !ValidateEvent(obj) {
			t.Fatalf("exchange event invalid: %q", line)
		}
	}
	// The heartbeat is rewritten on every committing cycle.
	hb, err := os.ReadFile(filepath.Join(outDir, HBName))
	if err != nil {
		t.Fatalf("read heartbeat: %v", err)
	}
	hbObj, ok := DecodeJSONObject(strings.TrimSpace(string(hb)))
	if !ok {
		t.Fatalf("heartbeat does not parse: %q", string(hb))
	}
	if seq, _ := asInt(hbObj["seq"]); seq != 1 {
		t.Fatalf("heartbeat seq = %d, want 1", seq)
	}
	if ts, _ := asInt(hbObj["ts"]); ts != 1757000000 {
		t.Fatalf("heartbeat ts = %d, want 1757000000", ts)
	}
}

func TestReaderEmptyWindowWritesHeartbeatOnly(t *testing.T) {
	reader, stateDir, outDir, children := newFixture(t)
	seedCommitted(t, stateDir)
	*children = append(*children, &fakeChild{rc: 0, lines: nil})

	outcome, err := reader.RunCycle()
	if err != nil {
		t.Fatalf("run cycle: %v", err)
	}
	if outcome != OutcomeEmpty {
		t.Fatalf("outcome = %q, want empty", outcome)
	}
	if _, ok, _ := LoadCommitted(stateDir); !ok {
		t.Fatal("committed disappeared")
	}
	committed, _, _ := LoadCommitted(stateDir)
	if committed.Seq != 0 || committed.Source.Value != "s=seed;i=1" {
		t.Fatalf("empty window moved state: %+v", committed)
	}
	if _, err := os.Stat(filepath.Join(outDir, EVFilename(1))); !os.IsNotExist(err) {
		t.Fatalf("empty window wrote an exchange file: %v", err)
	}
	hb, err := os.ReadFile(filepath.Join(outDir, HBName))
	if err != nil {
		t.Fatalf("empty window wrote no heartbeat: %v", err)
	}
	hbObj, _ := DecodeJSONObject(strings.TrimSpace(string(hb)))
	if seq, _ := asInt(hbObj["seq"]); seq != 0 {
		t.Fatalf("heartbeat seq = %d, want the unchanged committed seq 0", seq)
	}
}

func TestReaderNonZeroExitBeforeFirstCursorFailsClosed(t *testing.T) {
	reader, stateDir, outDir, children := newFixture(t)
	seedCommitted(t, stateDir)
	*children = append(*children, &fakeChild{rc: 1, lines: nil})

	if _, err := reader.RunCycle(); FailureCode(err) != CodeSourceUnavailable {
		t.Fatalf("err = %v, want %s", err, CodeSourceUnavailable)
	}
	committed, _, _ := LoadCommitted(stateDir)
	if committed.Seq != 0 || committed.Epoch != 1 {
		t.Fatalf("fail-stop moved state: %+v", committed)
	}
	if _, err := os.Stat(filepath.Join(outDir, EVFilename(1))); !os.IsNotExist(err) {
		t.Fatal("fail-stop wrote an exchange file")
	}
}

func TestReaderMidBatchFailureDiscardsBatch(t *testing.T) {
	reader, stateDir, outDir, children := newFixture(t)
	seedCommitted(t, stateDir)
	*children = append(*children, &fakeChild{rc: 1, lines: []string{
		entry("s=a;i=1", "ERROR failed to dial tcp 1.2.3.4:443: i/o timeout", "3", 1757000001000000),
	}})

	if _, err := reader.RunCycle(); FailureCode(err) != CodeSourceUnavailable {
		t.Fatalf("err = %v, want %s", err, CodeSourceUnavailable)
	}
	if _, ok, _ := LoadPending(stateDir); ok {
		t.Fatal("a discarded batch left a pending state")
	}
	if _, err := os.Stat(filepath.Join(outDir, EVFilename(1))); !os.IsNotExist(err) {
		t.Fatal("a discarded batch wrote an exchange file")
	}
	committed, _, _ := LoadCommitted(stateDir)
	if committed.Seq != 0 {
		t.Fatalf("a discarded batch advanced the cursor: %+v", committed)
	}
}

func TestReaderCursorInvalidDiscardsWholeBatch(t *testing.T) {
	reader, stateDir, outDir, children := newFixture(t)
	seedCommitted(t, stateDir)
	*children = append(*children, &fakeChild{rc: 0, lines: []string{
		entry("s=a;i=1", "ERROR failed to dial tcp 1.2.3.4:443: i/o timeout", "3", 1757000001000000),
		// Second line has no usable cursor: the FIRST one must not be committed
		// either, because the cursor may not cross an unlocatable record.
		`{"__REALTIME_TIMESTAMP":"1757000002000000","MESSAGE":"ERROR broken pipe"}`,
	}})

	if _, err := reader.RunCycle(); FailureCode(err) != CodeCursorInvalid {
		t.Fatalf("err = %v, want %s", err, CodeCursorInvalid)
	}
	if _, err := os.Stat(filepath.Join(outDir, EVFilename(1))); !os.IsNotExist(err) {
		t.Fatal("an invalid-cursor batch wrote an exchange file")
	}
	committed, _, _ := LoadCommitted(stateDir)
	if committed.Seq != 0 {
		t.Fatalf("an invalid-cursor batch advanced the cursor: %+v", committed)
	}
}

func TestReaderExchangeWriteFailureDoesNotAdvanceCursor(t *testing.T) {
	reader, stateDir, outDir, children := newFixture(t)
	seedCommitted(t, stateDir)
	reader.opts.Faults = map[string]struct{}{"file.create": {}}
	*children = append(*children, &fakeChild{rc: 0, lines: []string{
		entry("s=a;i=1", "ERROR broken pipe", "3", 1757000001000000),
	}})

	if _, err := reader.RunCycle(); FailureCode(err) != CodeWriterFailed {
		t.Fatalf("err = %v, want %s", err, CodeWriterFailed)
	}
	committed, _, _ := LoadCommitted(stateDir)
	if committed.Seq != 0 || committed.Source.Value != "s=seed;i=1" {
		t.Fatalf("writer failure advanced the cursor: %+v", committed)
	}
	// The crash shape: pending is durable, no exchange file. Recovery row 3.
	pending, ok, _ := LoadPending(stateDir)
	if !ok {
		t.Fatal("writer failure did not leave the durable pending it wrote first")
	}
	if pending.Seq != 1 || pending.SourceEnd.Value != "s=a;i=1" {
		t.Fatalf("pending = %+v", pending)
	}
	if _, err := os.Stat(filepath.Join(outDir, EVFilename(1))); !os.IsNotExist(err) {
		t.Fatal("writer failure published an exchange file")
	}
}

// TestReaderStartupFinishesCommit is recovery row 2: a durable exchange file whose
// header agrees with pending means the crash landed between step 3 and step 4, and
// the SAME logical step-4 must complete.
func TestReaderStartupFinishesCommit(t *testing.T) {
	reader, stateDir, outDir, _ := newFixture(t)
	seedCommitted(t, stateDir)
	pending := Pending{
		Run: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Seq: 1, Epoch: 1,
		Boundary: BoundaryColdStart, SourceEnd: Source{Mode: "cursor", Value: "s=a;i=7"},
	}
	if err := WritePending(stateDir, pending); err != nil {
		t.Fatalf("write pending: %v", err)
	}
	body, err := encodeObject(sortedObject(
		"t", pyval.VString("h"), "v", pyval.VInt(1), "cv", pyval.VInt(1),
		"seq", pyval.VInt(1), "run", pyval.VString(pending.Run),
		"epoch", pyval.VInt(1), "boundary", pyval.VString(BoundaryColdStart),
		"lines", pyval.VInt(0), "eligible", pyval.VInt(0),
		"info_dropped", pyval.VInt(0), "nomatch_dropped", pyval.VInt(0),
		"priority_unusable", pyval.VInt(0), "pfail", pyval.VInt(0),
		"limited", pyval.VInt(0),
	))
	if err != nil {
		t.Fatalf("encode header: %v", err)
	}
	path := filepath.Join(outDir, EVFilename(1))
	if err := os.WriteFile(path, append(body, '\n'), 0o600); err != nil {
		t.Fatalf("write exchange: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read exchange: %v", err)
	}

	if err := reader.Startup(); err != nil {
		t.Fatalf("startup: %v", err)
	}
	committed, ok, _ := LoadCommitted(stateDir)
	if !ok || committed.Seq != 1 || committed.Boundary != BoundaryNone {
		t.Fatalf("committed = %+v ok=%v, want seq 1 / NONE", committed, ok)
	}
	if committed.Source.Value != "s=a;i=7" {
		t.Fatalf("source = %+v, want the pending end cursor", committed.Source)
	}
	if _, ok, _ := LoadPending(stateDir); ok {
		t.Fatal("pending survived a completed row-2 recovery")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-read exchange: %v", err)
	}
	if string(before) != string(after) {
		t.Fatal("recovery rewrote the durable exchange file; it must never be regenerated")
	}
}

// TestReaderStartupFailsClosedOnUnreachableShape pins that a durable ev above
// committed.seq+1 is refused with ZERO writes, not repaired.
func TestReaderStartupFailsClosedOnUnreachableShape(t *testing.T) {
	reader, stateDir, outDir, _ := newFixture(t)
	seedCommitted(t, stateDir)
	path := filepath.Join(outDir, EVFilename(5))
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write stray exchange: %v", err)
	}
	before, _ := os.ReadFile(path)

	if err := reader.Startup(); FailureCode(err) != CodeStateCorruption {
		t.Fatalf("err = %v, want %s", err, CodeStateCorruption)
	}
	committed, _, _ := LoadCommitted(stateDir)
	if committed.Seq != 0 {
		t.Fatalf("fail-closed startup moved state: %+v", committed)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("fail-closed startup mutated the unreachable file")
	}
}

// TestReaderRetentionEvictsLowestSeqOnly pins that GC touches only this reader's
// own ev files, oldest first, and never the heartbeat.
func TestReaderRetentionEvictsLowestSeqOnly(t *testing.T) {
	reader, _, outDir, _ := newFixture(t)
	if err := os.WriteFile(filepath.Join(outDir, HBName), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "unrelated"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write unrelated: %v", err)
	}
	for seq := int64(1); seq <= RetentionMaxFiles+1; seq++ {
		if err := os.WriteFile(filepath.Join(outDir, EVFilename(seq)), []byte("x"), 0o600); err != nil {
			t.Fatalf("write ev %d: %v", seq, err)
		}
	}
	if err := reader.EnforceRetention(); err != nil {
		t.Fatalf("retention: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, EVFilename(1))); !os.IsNotExist(err) {
		t.Fatal("retention kept the lowest sequence")
	}
	if _, err := os.Stat(filepath.Join(outDir, EVFilename(RetentionMaxFiles+1))); err != nil {
		t.Fatalf("retention evicted the newest file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, HBName)); err != nil {
		t.Fatalf("retention evicted the heartbeat: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "unrelated")); err != nil {
		t.Fatalf("retention evicted a file it does not own: %v", err)
	}
}

// TestReaderRefusesSymlinkedOutDir pins the installer contract: the reader never
// creates its exchange directory and never writes through a link.
func TestReaderRefusesSymlinkedOutDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs a privilege Windows CI does not grant")
	}
	reader, stateDir, outDir, children := newFixture(t)
	seedCommitted(t, stateDir)
	link := filepath.Join(filepath.Dir(outDir), "out-link")
	if err := os.Symlink(outDir, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	reader.opts.OutDir = link
	*children = append(*children, &fakeChild{rc: 0, lines: []string{
		entry("s=a;i=1", "ERROR broken pipe", "3", 1757000001000000),
	}})
	if _, err := reader.RunCycle(); FailureCode(err) != CodeWriterFailed {
		t.Fatalf("err = %v, want %s", err, CodeWriterFailed)
	}
}

// TestFingerprintKeyIsStableAndPrivate pins the key lifecycle: created once, 32
// bytes, 0600 on POSIX, and never regenerated by a later load.
func TestFingerprintKeyIsStableAndPrivate(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateKey(dir)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	if len(first) != 32 {
		t.Fatalf("key length = %d, want 32", len(first))
	}
	second, err := LoadOrCreateKey(dir)
	if err != nil {
		t.Fatalf("reload key: %v", err)
	}
	if string(first) != string(second) {
		t.Fatal("key was regenerated on reload; stored fingerprints would stop matching")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, KeyFilename))
		if err != nil {
			t.Fatalf("stat key: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("key mode = %04o, want 0600", perm)
		}
	}
	// A short key is a failure, never a repair.
	path := filepath.Join(dir, KeyFilename)
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatalf("truncate key: %v", err)
	}
	if _, err := LoadOrCreateKey(dir); err == nil {
		t.Fatal("a malformed key was accepted")
	}
}
