package export

// The single-writer atomic publisher.
//
// Publication contract, all of it load-bearing:
//
//   - ONE writer goroutine per monitor process. The broker hands over an
//     already-sanitized projection through a queue that holds at most ONE
//     pending item; a newer projection replaces the older one. Submit is
//     non-blocking and can never stall on disk I/O.
//   - A publish writes a temp file in the SAME directory as the final path,
//     chmods it to 0640 BEFORE publication, fsyncs the file, then atomically
//     renames it over the final path. Consequences: a reader never sees a
//     partial document, a failed write leaves the previous complete file in
//     place, and the final path is never opened for writing (no symlink-follow
//     hazard at publication time).
//   - Durability tradeoff: the FILE is fsynced before the rename, so the
//     published contents survive a crash right after publication. The DIRECTORY
//     is fsynced best-effort only; a power loss in the narrow window between
//     rename and directory flush may lose the LATEST publication (the previous
//     complete document remains). It can never expose partial JSON, and a
//     monitor restart removes any leftover before serving again.
//   - Write failures are contained: they never reach the broker, never stop the
//     writer, never touch the collector, and are rate-limited to one stderr line
//     per ERROR_LOG_INTERVAL with no payload and no path.
//   - prepare() removes a leftover export from a previous process BEFORE
//     serving. If it cannot, the writer refuses to start (fail closed), so a
//     stale file can never look fresh. A new source_epoch is created per writer.

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

const (
	// threadWaitSeconds bounds how long the writer sleeps before noticing a stop.
	threadWaitSeconds = 500 * time.Millisecond
	// errorLogInterval rate-limits the stderr failure line.
	errorLogInterval = 60.0
	tempPrefix       = ".traffic-export-"
	tempSuffix       = ".tmp"
	finalFileMode    = 0o640
)

// Stats is the writer's observable counters. They exist so a monitor can report
// "the export is failing" without reading the file.
type Stats struct {
	Published int64
	Errors    int64
	Dropped   int64
	LastError string
}

// Writer publishes the restricted export.
//
// Disabled usage is simply "do not construct one": no goroutine, no queue, no
// file and no path access exists until an instance is created and prepared.
type Writer struct {
	path     string
	inbounds []tracker.InboundSpec
	clock    func() float64

	sourceEpoch string
	prepared    bool

	queue chan tracker.ExportProjection
	stop  chan struct{}
	done  chan struct{}

	mu           sync.Mutex
	sequence     int64
	published    int64
	errors       int64
	dropped      int64
	lastError    string
	lastErrorLog float64

	// logMu serialises the failure sink. recordError can be reached from the
	// writer goroutine AND from a direct Publish caller, so without this the seam
	// could be entered twice at once -- an unsynchronised writer there is a data
	// race on the caller's sink, and the race detector found exactly that.
	//
	// It is deliberately NOT mu: holding mu across an arbitrary callback would let
	// a slow sink block Stats() and Submit(), turning a logging stall into a
	// monitor stall.
	logMu sync.Mutex

	// stderr receives the rate-limited failure line. It is a seam so a test can
	// assert the line contains no payload and no path. Calls are serialised by
	// logMu, so an implementation does not have to be goroutine-safe.
	stderr func(string)
}

// WriterOptions configures a Writer.
type WriterOptions struct {
	Path     string
	Inbounds []tracker.InboundSpec
	Clock    func() float64
	// SourceEpoch, when empty, is generated. Tests pin it so two runtimes can
	// produce byte-identical documents.
	SourceEpoch string
	// Stderr overrides the failure sink (defaults to os.Stderr).
	Stderr func(string)
}

// NewWriter validates the configuration and returns a Writer.
func NewWriter(opts WriterOptions) (*Writer, error) {
	path, err := ValidateExportPath(opts.Path)
	if err != nil {
		return nil, err
	}
	if len(opts.Inbounds) == 0 {
		return nil, cfgErr("at least 1 inbound is required")
	}
	seen := map[string]struct{}{}
	for _, spec := range opts.Inbounds {
		if spec.Tag == "" || spec.Kind == "" {
			return nil, cfgErr("invalid inbound specification")
		}
		if _, dup := seen[spec.Tag]; dup {
			return nil, cfgErr("duplicate inbound tag %q in the allow-list", spec.Tag)
		}
		seen[spec.Tag] = struct{}{}
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	epoch := opts.SourceEpoch
	if epoch == "" {
		generated, err := NewSourceEpoch()
		if err != nil {
			return nil, err
		}
		epoch = generated
	}
	// Fail fast on a caller-supplied epoch that could never be published.
	if _, err := BuildDocument(EmptyProjection(int64(clock())), epoch, 0, int64(clock())); err != nil {
		return nil, err
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = func(line string) { _, _ = os.Stderr.WriteString(line) }
	}
	inbounds := make([]tracker.InboundSpec, len(opts.Inbounds))
	copy(inbounds, opts.Inbounds)
	return &Writer{
		path:        path,
		inbounds:    inbounds,
		clock:       clock,
		sourceEpoch: epoch,
		queue:       make(chan tracker.ExportProjection, 1),
		stop:        make(chan struct{}),
		stderr:      stderr,
	}, nil
}

// Path returns the validated final path.
func (w *Writer) Path() string { return w.path }

// SourceEpoch returns this writer's observation epoch.
func (w *Writer) SourceEpoch() string { return w.sourceEpoch }

// Inbounds returns the operator allow-list, which the broker projects against.
func (w *Writer) Inbounds() []tracker.InboundSpec {
	out := make([]tracker.InboundSpec, len(w.inbounds))
	copy(out, w.inbounds)
	return out
}

// Prepare validates again, then removes a leftover export from a previous
// process. It must run BEFORE the monitor serves.
func (w *Writer) Prepare() error {
	path, err := ValidateExportPath(w.path)
	if err != nil {
		return err
	}
	w.path = path

	if _, err := os.Lstat(w.path); err == nil {
		if err := os.Remove(w.path); err != nil {
			return cfgErr("cannot remove the stale export file before serving (fail closed)")
		}
	} else if !os.IsNotExist(err) {
		return cfgErr("cannot inspect the existing export file")
	}

	dir := filepath.Dir(w.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return cfgErr("cannot inspect the export directory before serving")
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, tempPrefix) && strings.HasSuffix(name, tempSuffix) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return cfgErr("cannot remove stale export temp files before serving (fail closed)")
			}
		}
	}
	w.prepared = true
	return nil
}

// Start launches the writer goroutine. It returns false when already running.
func (w *Writer) Start() (bool, error) {
	if !w.prepared {
		return false, &ConfigError{Reason: "Prepare() must run before Start()"}
	}
	w.mu.Lock()
	if w.done != nil {
		select {
		case <-w.done:
			// previous goroutine exited; a restart is allowed
		default:
			w.mu.Unlock()
			return false, nil
		}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	w.stop = stop
	w.done = done
	w.mu.Unlock()

	go w.run(stop, done)
	return true, nil
}

// Stop ends the writer and reports whether it exited within the timeout.
func (w *Writer) Stop(timeout time.Duration) bool {
	w.mu.Lock()
	stop := w.stop
	done := w.done
	w.mu.Unlock()
	if stop == nil || done == nil {
		return true
	}
	select {
	case <-stop:
		// already stopped
	default:
		close(stop)
	}
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// Running reports whether the writer goroutine is alive.
func (w *Writer) Running() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.done == nil {
		return false
	}
	select {
	case <-w.done:
		return false
	default:
		return true
	}
}

// Submit hands the latest sanitized projection to the writer. It never blocks.
//
// The queue holds at most one pending projection: a newer one replaces the older
// one. It returns false only when the writer is stopped.
func (w *Writer) Submit(projection tracker.ExportProjection) bool {
	w.mu.Lock()
	stop := w.stop
	w.mu.Unlock()
	if stop != nil {
		select {
		case <-stop:
			return false
		default:
		}
	}
	select {
	case w.queue <- projection:
		return true
	default:
	}
	// Full: drop the older pending document and put this one in its place. A
	// slow disk must never make the export lag behind by a queue of stale
	// documents.
	select {
	case <-w.queue:
	default:
	}
	w.mu.Lock()
	w.dropped++
	w.mu.Unlock()
	select {
	case w.queue <- projection:
		return true
	default:
		return false
	}
}

func (w *Writer) run(stop, done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		case <-time.After(threadWaitSeconds):
			continue
		case projection := <-w.queue:
			if err := w.Publish(projection, nil); err != nil {
				w.recordError(err)
			}
		}
	}
}

func (w *Writer) recordError(err error) {
	kind := errorKind(err)
	w.mu.Lock()
	w.errors++
	w.lastError = kind
	now := w.clock()
	shouldLog := w.lastErrorLog == 0 || (now-w.lastErrorLog) >= errorLogInterval
	if shouldLog {
		w.lastErrorLog = now
	}
	w.mu.Unlock()
	if shouldLog {
		// No payload, no path, no exception text: journal hygiene, and the file
		// may be blocked by a transient condition that retries will fix.
		//
		// logMu, not mu: the sink is called from at most one goroutine at a time,
		// and never while the writer's own state lock is held.
		w.logMu.Lock()
		w.stderr("monitor traffic export: publish failed (" + kind +
			"); dashboard and collector unaffected\n")
		w.logMu.Unlock()
	}
}

func errorKind(err error) string {
	switch err.(type) {
	case *ConfigError:
		return "ConfigError"
	case *DocumentError:
		return "DocumentError"
	default:
		return "OSError"
	}
}

// Publish builds and atomically publishes one document. It returns an error on
// any failure; the writer goroutine contains it, a direct caller may not.
func (w *Writer) Publish(projection tracker.ExportProjection, now *float64) error {
	generatedAt := int64(w.clock())
	if now != nil {
		generatedAt = int64(*now)
	}
	w.mu.Lock()
	sequence := w.sequence
	w.mu.Unlock()

	document, err := BuildDocument(projection, w.sourceEpoch, sequence, generatedAt)
	if err != nil {
		return err
	}
	payload, err := EncodeDocument(document)
	if err != nil {
		return err
	}
	if err := w.atomicWrite(payload); err != nil {
		return err
	}
	w.mu.Lock()
	w.sequence = sequence + 1
	w.published++
	w.mu.Unlock()
	return nil
}

func (w *Writer) atomicWrite(payload []byte) error {
	dir := filepath.Dir(w.path)
	tmp, err := os.CreateTemp(dir, tempPrefix+"*"+tempSuffix)
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()

	// Set the final mode BEFORE the rename: a reader must never observe the
	// export with a wider mode, not even for an instant.
	if err := tmp.Chmod(finalFileMode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, w.path); err != nil {
		return err
	}
	cleanup = false
	syncDirectory(dir)
	return nil
}

// syncDirectory flushes the directory entry so a crash cannot lose the rename.
// It is best effort: the file itself was already fsynced BEFORE the rename, so a
// reader can never observe a partial document either way.
func syncDirectory(dir string) {
	handle, err := os.Open(dir)
	if err != nil {
		return
	}
	defer handle.Close()
	_ = handle.Sync()
}

// Stats returns the writer counters.
func (w *Writer) Stats() Stats {
	w.mu.Lock()
	defer w.mu.Unlock()
	return Stats{
		Published: w.published,
		Errors:    w.errors,
		Dropped:   w.dropped,
		LastError: w.lastError,
	}
}
