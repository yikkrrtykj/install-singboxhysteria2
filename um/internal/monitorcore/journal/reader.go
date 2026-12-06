package journal

import (
	"bufio"
	"crypto/rand"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// DefaultUnit is the compiled-in journal unit. It is overridable only through the
// unit's own Environment=, and an invalid override fails closed rather than being
// sanitised into something usable.
const DefaultUnit = "sing-box.service"

// UnitEnvVar is the override variable.
const UnitEnvVar = "SBOX_JR_UNIT"

var unitRe = regexp.MustCompile(`\A[A-Za-z0-9_.@-]{1,64}\z`)

// Default directories, fixed by the installer contract.
const (
	DefaultStateDir = "/var/lib/sbox-journal/state"
	DefaultOutDir   = "/var/lib/sbox-journal/out"
)

// ResolveUnit reads the unit override, failing closed on bad grammar.
func ResolveUnit(env func(string) string) (string, error) {
	if env == nil {
		env = os.Getenv
	}
	value := env(UnitEnvVar)
	if value == "" {
		return DefaultUnit, nil
	}
	if !unitRe.MatchString(value) {
		return "", errUnitInvalid
	}
	return value, nil
}

// Command is one running journalctl child.
//
// The interface exists so the poll protocol is testable without a journal: the
// reconnect and truncation rules are the interesting behaviour, and they must not
// require a real journald to exercise.
type Command interface {
	// Stdout is the child's standard output.
	Stdout() io.ReadCloser
	// Wait blocks for exit and returns the exit status.
	Wait() (int, error)
	// Terminate asks the child to stop, then waits with a bound.
	Terminate()
	// Kill is the last resort.
	Kill()
}

// Execer starts a command. Production always uses ExecCommand; tests supply a
// fake.
type Execer func(argv []string) (Command, error)

// ExecCommand is the production Execer: fixed argv in list form, stderr
// discarded, stdin closed.
//
// stderr is DEVNULL on purpose: journalctl's wording never reaches any artifact
// of ours, and its messages can contain unit names and cursor values.
func ExecCommand(argv []string) (Command, error) {
	if len(argv) == 0 {
		return nil, errSourceUnavailable
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stderr = nil
	cmd.Stdin = nil
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errSourceUnavailable
	}
	if err := cmd.Start(); err != nil {
		return nil, errSourceUnavailable
	}
	return &execCommand{cmd: cmd, stdout: stdout}, nil
}

type execCommand struct {
	cmd    *exec.Cmd
	stdout io.ReadCloser
}

func (c *execCommand) Stdout() io.ReadCloser { return c.stdout }

func (c *execCommand) Wait() (int, error) {
	err := c.cmd.Wait()
	if err == nil {
		return 0, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode(), nil
	}
	return -1, err
}

func (c *execCommand) Terminate() {
	if c.cmd.Process == nil {
		return
	}
	_ = c.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() {
		_ = c.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Duration(ChildWaitTimeout * float64(time.Second))):
		c.Kill()
	}
}

func (c *execCommand) Kill() {
	if c.cmd.Process == nil {
		return
	}
	_ = c.cmd.Process.Kill()
}

// ReaderOptions configures a Reader.
type ReaderOptions struct {
	StateDir   string
	OutDir     string
	Journalctl string
	Unit       string
	RunID      string
	Now        func() time.Time
	Exec       Execer
	// Faults is a test-only set of "<kind>.<point>" names at which the reader
	// fails INSTEAD of crossing that durability boundary. Production leaves it
	// empty.
	Faults map[string]struct{}
}

// Reader is the dedicated journal-read producer. It runs ONLY as the reader
// identity under its own unit; nothing here is wired to the production service in
// G2-A.
type Reader struct {
	opts ReaderOptions
	key  []byte
}

// NewReader validates the options and returns a Reader.
func NewReader(opts ReaderOptions) (*Reader, error) {
	if opts.Journalctl == "" {
		opts.Journalctl = "journalctl"
	}
	if opts.Unit == "" {
		unit, err := ResolveUnit(nil)
		if err != nil {
			return nil, err
		}
		opts.Unit = unit
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Exec == nil {
		opts.Exec = ExecCommand
	}
	if opts.RunID == "" {
		runID, err := newRunID()
		if err != nil {
			return nil, errWriterFailed
		}
		opts.RunID = runID
	}
	if !RunRe.MatchString(opts.RunID) {
		return nil, errWriterFailed
	}
	return &Reader{opts: opts}, nil
}

// fault returns a gate that fails at a named durability boundary, or nil.
func (r *Reader) fault(kind, point string) error {
	if len(r.opts.Faults) == 0 {
		return nil
	}
	if _, ok := r.opts.Faults[kind+"."+point]; ok {
		return &CrashInjected{Point: kind + "." + point}
	}
	return nil
}

// ---------------------------------------------------------------------------
// journalctl child
// ---------------------------------------------------------------------------

// CaptureTailAnchor obtains the journal tail cursor ONCE: "now" as a FACT in the
// journal, never a recomputed timestamp. On any failure it returns the durable
// since fallback -- ONE fixed local-form string that every poll reuses verbatim
// until the first committable cursor exists.
func (r *Reader) CaptureTailAnchor() (Source, error) {
	argv := []string{r.opts.Journalctl, "-u", r.opts.Unit, "-n", "0", "--show-cursor"}
	child, err := r.opts.Exec(argv)
	if err == nil {
		stdout, readErr := io.ReadAll(child.Stdout())
		code, waitErr := child.Wait()
		if readErr == nil && waitErr == nil && code == 0 {
			if cursor, ok := ParseShowCursor(string(stdout)); ok {
				return Source{Mode: "cursor", Value: cursor}, nil
			}
		}
	}
	since, err := NormalizeJournalctlSince(NowJournalctlForm(r.opts.Now))
	if err != nil {
		return Source{}, errStateCorruption
	}
	return Source{Mode: "since", Value: since}, nil
}

// pollArgv builds the poll argv. The cursor and unit are passed as direct
// list-form elements: never shell-interpolated, never logged.
func (r *Reader) pollArgv(source Source) []string {
	argv := []string{r.opts.Journalctl, "-u", r.opts.Unit, "-o", "json", "--quiet"}
	if source.Mode == "cursor" {
		return append(argv, "--after-cursor", source.Value)
	}
	return append(argv, "--since", source.Value)
}

// ---------------------------------------------------------------------------
// startup / crash recovery
// ---------------------------------------------------------------------------

// Startup runs the C2 recovery table.
//
// Cross-run pending is legitimate: a crash between the durable exchange file and
// the committed replacement leaves exactly that shape, and row 2 finishes the
// SAME logical step-4 rather than re-doing the window.
func (r *Reader) Startup() error {
	CleanScratch(r.opts.StateDir, r.opts.OutDir)
	committed, haveCommitted, err := LoadCommitted(r.opts.StateDir)
	if err != nil {
		return errStateCorruption
	}
	pending, havePending, err := LoadPending(r.opts.StateDir)
	if err != nil {
		return errStateCorruption
	}
	seqs := DurableEVSeqs(r.opts.OutDir)
	var committedPtr *Committed
	if haveCommitted {
		committedPtr = &committed
	}
	var pendingPtr *Pending
	if havePending {
		pendingPtr = &pending
	}
	_, action := EvaluateRecovery(committedPtr, pendingPtr, seqs, r.opts.OutDir)
	switch action {
	case ActionFailClosed:
		// Zero writes to state/ and out/: un-sticking is a human, reviewed
		// action, never an automatic regenerate. A durable ev-N can never be
		// silently regenerated under N or N+1.
		return errStateCorruption
	case ActionFirstActivation:
		anchor, err := r.CaptureTailAnchor()
		if err != nil {
			return err
		}
		if err := r.fault("activate", "tmp_open"); err != nil {
			return err
		}
		if err := WriteCommitted(r.opts.StateDir,
			Committed{Seq: 0, Epoch: 1, Boundary: BoundaryColdStart, Source: anchor},
			r.opts.RunID); err != nil {
			return errWriterFailed
		}
		return r.EnforceRetention()
	case ActionFinishCommit:
		if err := r.fault("recover_commit", "tmp_open"); err != nil {
			return err
		}
		if err := WriteCommitted(r.opts.StateDir, Step4Committed(*pendingPtr), r.opts.RunID); err != nil {
			return errWriterFailed
		}
		if err := r.fault("recover_unlink", "unlink"); err != nil {
			return err
		}
		if err := RemovePending(r.opts.StateDir); err != nil {
			return errWriterFailed
		}
		return r.EnforceRetention()
	case ActionRepoll:
		if pendingPtr != nil {
			// Rows 3/4: nothing durable exists for that seq, so re-polling from
			// the UNCHANGED committed cursor regenerates the same window under
			// the same seq. Unlinking stale pending here is the recipe's step-5
			// operation.
			if err := r.fault("stale_unlink", "unlink"); err != nil {
				return err
			}
			if err := RemovePending(r.opts.StateDir); err != nil {
				return errWriterFailed
			}
		}
	}
	// Every restart re-proves the hard ceiling AFTER recovery and BEFORE any new
	// poll, so a durable GC failure cannot grow out/ by one file per restart.
	return r.EnforceRetention()
}

// ---------------------------------------------------------------------------
// one poll + commit cycle
// ---------------------------------------------------------------------------

// CycleOutcome is the result of one cycle.
type CycleOutcome string

// Cycle outcomes.
const (
	OutcomeCommitted CycleOutcome = "committed"
	OutcomeEmpty     CycleOutcome = "empty"
)

// RunCycle executes one full cycle.
//
// ANY failure returns a *Failure and the PROCESS exits: there is no in-process
// retry loop, because rows 3-6 of the outcome table exist precisely so that
// systemd's Restart=on-failure owns the backoff.
func (r *Reader) RunCycle() (CycleOutcome, error) {
	committed, have, err := LoadCommitted(r.opts.StateDir)
	if err != nil || !have {
		return "", errStateCorruption
	}
	child, err := r.opts.Exec(r.pollArgv(committed.Source))
	if err != nil {
		// journalctl could not even start: indeterminate source failure. Zero
		// state movement.
		return "", errSourceUnavailable
	}
	consumed, truncated, err := r.consume(child)
	if err != nil {
		return "", err
	}
	return r.finishCycle(committed, consumed, truncated)
}

// consume reads the child's stdout strictly line by line.
//
// A read error is deliberately NOT a source failure: a partially read stream has
// already produced some usable cursors, and the outcome table decides what to do
// with those. Only the child's exit status can make a batch unusable.
func (r *Reader) consume(child Command) (*Batch, bool, error) {
	consumed := NewBatch(nil, func() ([]byte, error) {
		key, err := LoadOrCreateKey(r.opts.StateDir)
		if err != nil {
			return nil, errWriterFailed
		}
		r.key = key
		return key, nil
	})
	truncated := false
	brokeEarly := false
	stream := child.Stdout()
	// A bufio.Reader rather than a Scanner: a Scanner imposes a token cap, and a
	// journal line over that cap would be silently truncated into a different
	// record instead of being classified.
	reader := bufio.NewReaderSize(stream, 64*1024)
	for {
		raw, readErr := reader.ReadString('\n')
		if raw == "" && readErr != nil {
			break
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			if readErr != nil {
				break
			}
			continue
		}
		consumed.Lines++
		entry, ok := DecodeJSONObject(line)
		if !ok {
			// EVERY non-blank output line must decode to a JSON object carrying
			// a usable __CURSOR. A malformed line makes the WHOLE batch
			// non-committable -- the committed cursor may never cross it.
			// `pfail` is only for valid-cursor entries whose MESSAGE or
			// timestamp payload is unusable.
			consumed.CursorInvalid = true
			brokeEarly = true
			break
		}
		cursor, _ := entry["__CURSOR"].(string)
		if !ValidateCursor(cursor) {
			// The whole batch becomes non-committable: never a silent skip past
			// an unlocatable record.
			consumed.CursorInvalid = true
			brokeEarly = true
			break
		}
		// The cursor is usable, so this entry counts as PROCESSED and the commit
		// cursor may advance past it even if its payload is unparsable --
		// re-polling must not loop on it.
		consumed.Processed++
		consumed.LastCursor = cursor
		message := entry["MESSAGE"]
		ts, haveTS := entryTimestamp(entry)
		if message != nil && haveTS {
			if err := consumed.Absorb(Assess(message, entry["PRIORITY"]), ts); err != nil {
				// The key is unavailable, so the window cannot be represented.
				// Abandon it whole: committing with an empty fp would change
				// what the Monitor stores.
				brokeEarly = true
				_ = stream.Close()
				child.Kill()
				_, _ = child.Wait()
				return consumed, truncated, errWriterFailed
			}
			if consumed.Processed >= BacklogCap {
				// Self-induced termination is a truncated_batch, NEVER a source
				// failure.
				truncated = true
				brokeEarly = true
				break
			}
		} else {
			consumed.Pfail++
		}
		if readErr != nil {
			break
		}
	}
	_ = stream.Close()
	if truncated || brokeEarly {
		// The unread tail is DISCARDED -- never represented as committed. A
		// child left running with a full pipe would block the next cycle.
		child.Terminate()
	}
	code, waitErr := child.Wait()
	if waitErr != nil {
		code = -1
	}
	consumed.FinalRC = code
	return consumed, truncated, nil
}

// finishCycle applies the D1 outcome table.
func (r *Reader) finishCycle(committed Committed, consumed *Batch, truncated bool) (CycleOutcome, error) {
	if consumed.CursorInvalid {
		// Row 6: discard, no pending written, nothing exported.
		return "", errCursorInvalid
	}
	if consumed.Processed == 0 {
		if truncated || consumed.FinalRC != 0 {
			// Row 5: non-zero exit BEFORE the first usable cursor, any cause:
			// fail-stop, zero movement -- no epoch bump, no cursor guessing.
			// Source-gap epochs exist only via the reviewed operator reset.
			return "", errSourceUnavailable
		}
		// Row 2: empty window -> heartbeat only, no file, no batch, and no
		// source-anchor movement.
		if err := r.writeHeartbeat(committed.Seq); err != nil {
			return "", err
		}
		return OutcomeEmpty, nil
	}
	if consumed.FinalRC != 0 && !truncated {
		// Row 4: mid-batch source failure. Discard the whole batch (nothing
		// exported); restart re-polls the unchanged range.
		return "", errSourceUnavailable
	}
	// Rows 1/3: commit through the LAST PROCESSED usable cursor.
	if err := r.commitBatch(committed, consumed); err != nil {
		return "", err
	}
	return OutcomeCommitted, nil
}

// commitBatch runs the C1 protocol: pending -> exchange file -> committed ->
// settle -> heartbeat -> retention.
func (r *Reader) commitBatch(committed Committed, consumed *Batch) error {
	seq := committed.Seq + 1
	pending := Pending{
		Run:       r.opts.RunID,
		Seq:       seq,
		Epoch:     committed.Epoch,
		Boundary:  committed.Boundary,
		SourceEnd: Source{Mode: "cursor", Value: consumed.LastCursor},
	}
	// Step 2: pending durable FIRST (including the state-dir fsync) before any
	// exchange-file write begins.
	if err := r.fault("pending", "tmp_open"); err != nil {
		return err
	}
	if err := WritePending(r.opts.StateDir, pending); err != nil {
		return errWriterFailed
	}
	// Step 3: part -> fsync -> rename -> fsync out dir.
	body, err := consumed.ExchangeBody(seq, r.opts.RunID, pending)
	if err != nil {
		return errWriterFailed
	}
	if err := r.writeExchangeFile(seq, body); err != nil {
		return err
	}
	// Step 4: THE authoritative commit. This is also the ONLY place the boundary
	// clears to NONE and since->cursor converts: one atomic object replacement.
	if err := r.fault("committed", "tmp_open"); err != nil {
		return err
	}
	if err := WriteCommitted(r.opts.StateDir, Step4Committed(pending), r.opts.RunID); err != nil {
		return errWriterFailed
	}
	// Step 5: settle pending.
	if err := r.fault("settle_unlink", "unlink"); err != nil {
		return err
	}
	if err := RemovePending(r.opts.StateDir); err != nil {
		return errWriterFailed
	}
	if err := r.writeHeartbeat(seq); err != nil {
		return err
	}
	return r.EnforceRetention()
}

// requireOutDir enforces the installer contract: the reader NEVER creates its
// exchange directory, and never writes through a symlink.
func (r *Reader) requireOutDir() error {
	info, err := os.Lstat(r.opts.OutDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errWriterFailed
	}
	return nil
}

// writeExchangeFile writes ev-<seq>.jsonl.part, fsyncs it, renames it, and fsyncs
// the directory.
func (r *Reader) writeExchangeFile(seq int64, body []byte) error {
	if err := r.requireOutDir(); err != nil {
		return err
	}
	part := filepath.Join(r.opts.OutDir, EVFilename(seq)+".part")
	final := filepath.Join(r.opts.OutDir, EVFilename(seq))
	if err := r.fault("file", "create"); err != nil {
		return err
	}
	file, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		silentUnlink(part)
		return errWriterFailed
	}
	if _, err := file.Write(body); err != nil {
		file.Close()
		silentUnlink(part)
		return errWriterFailed
	}
	if err := file.Sync(); err != nil {
		file.Close()
		silentUnlink(part)
		return errWriterFailed
	}
	if err := file.Close(); err != nil {
		silentUnlink(part)
		return errWriterFailed
	}
	if err := os.Chmod(part, 0o640); err != nil {
		silentUnlink(part)
		return errWriterFailed
	}
	if err := r.fault("file", "rename"); err != nil {
		return err
	}
	if err := os.Rename(part, final); err != nil {
		silentUnlink(part)
		return errWriterFailed
	}
	if err := r.fault("file", "dir_fsync"); err != nil {
		return err
	}
	if err := fsyncDir(r.opts.OutDir); err != nil {
		return errWriterFailed
	}
	return nil
}

// writeHeartbeat rewrites out/hb EVERY cycle, with or without an event batch.
//
// Reader staleness is Monitor-derived from this file's age and nothing else, so a
// reader that stops writing it must look stale even if it is still running.
func (r *Reader) writeHeartbeat(seq int64) error {
	if err := r.requireOutDir(); err != nil {
		return err
	}
	tmp := filepath.Join(r.opts.OutDir, HBName+".tmp-"+r.opts.RunID)
	final := filepath.Join(r.opts.OutDir, HBName)
	payload, err := encodeObject(sortedObject(
		"seq", pyval.VInt(seq),
		"ts", pyval.VInt(int64(r.opts.Now().Unix())),
	))
	if err != nil {
		return errWriterFailed
	}
	payload = append(payload, '\n')
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		silentUnlink(tmp)
		return errWriterFailed
	}
	if _, err := file.Write(payload); err != nil {
		file.Close()
		silentUnlink(tmp)
		return errWriterFailed
	}
	if err := file.Sync(); err != nil {
		file.Close()
		silentUnlink(tmp)
		return errWriterFailed
	}
	if err := file.Close(); err != nil {
		silentUnlink(tmp)
		return errWriterFailed
	}
	if err := os.Chmod(tmp, 0o640); err != nil {
		silentUnlink(tmp)
		return errWriterFailed
	}
	if err := os.Rename(tmp, final); err != nil {
		silentUnlink(tmp)
		return errWriterFailed
	}
	if err := fsyncDir(r.opts.OutDir); err != nil {
		return errWriterFailed
	}
	return nil
}

// EnforceRetention applies the bounded failure semantics: oldest-first (lowest
// seq) eviction of THIS reader's own durable ev files only -- never the heartbeat,
// never anything else in out/.
//
// A stopped Monitor causes bounded, gap-detectable loss, never unbounded growth.
// Every failure that makes the ceiling unverifiable or unenforceable is
// fail-stop: an enumeration error, a non-regular file wearing the ev grammar, an
// unlink while still over bound, and the post-GC directory fsync.
func (r *Reader) EnforceRetention() error {
	entries, err := os.ReadDir(r.opts.OutDir)
	if err != nil {
		return errWriterFailed
	}
	candidates := make([]evCandidate, 0, len(entries))
	for _, entry := range entries {
		match := FilenameRe.FindStringSubmatch(entry.Name())
		if match == nil {
			continue
		}
		seq, ok := parseSeq(match[1])
		if !ok {
			continue
		}
		path := filepath.Join(r.opts.OutDir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			if os.IsNotExist(err) {
				// A vanished candidate cannot contribute growth.
				continue
			}
			return errWriterFailed
		}
		if !info.Mode().IsRegular() {
			// A symlink/dir/FIFO wearing our ev grammar: the byte bound cannot
			// be trusted around it -- fail closed.
			return errWriterFailed
		}
		candidates = append(candidates, evCandidate{seq: seq, size: info.Size()})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].seq < candidates[j].seq })
	var total int64
	for _, item := range candidates {
		total += item.size
	}
	changed := false
	for len(candidates) > 0 &&
		(len(candidates) > RetentionMaxFiles || total > RetentionMaxBytes) {
		item := candidates[0]
		candidates = candidates[1:]
		if err := os.Remove(filepath.Join(r.opts.OutDir, EVFilename(item.seq))); err != nil {
			if os.IsNotExist(err) {
				total -= item.size
				continue
			}
			// Unlink failure while OVER the hard bound: the growth would
			// continue unchecked next cycle -- fail-stop.
			return errWriterFailed
		}
		changed = true
		total -= item.size
	}
	if changed {
		if err := fsyncDir(r.opts.OutDir); err != nil {
			return errWriterFailed
		}
	}
	return nil
}

// ResetFromNow performs the operator source-gap reset: the ONLY epoch-transition
// path apart from first activation.
//
// It re-validates state through the C2 table and refuses unless settled and
// consistent, then performs the transition atomically: epoch+1, boundary
// SOURCE_GAP, seq PRESERVED, and a freshly captured tail anchor. A reset must
// never swallow an unexported-but-durable batch, so anything in flight is refused
// rather than recovered here.
func (r *Reader) ResetFromNow() error {
	CleanScratch(r.opts.StateDir, r.opts.OutDir)
	committed, have, err := LoadCommitted(r.opts.StateDir)
	if err != nil || !have {
		return errResetRefused
	}
	pending, havePending, err := LoadPending(r.opts.StateDir)
	if err != nil {
		return errResetRefused
	}
	var pendingPtr *Pending
	if havePending {
		pendingPtr = &pending
	}
	seqs := DurableEVSeqs(r.opts.OutDir)
	_, action := EvaluateRecovery(&committed, pendingPtr, seqs, r.opts.OutDir)
	if action == ActionRepoll && pendingPtr != nil {
		// Rows 3/4 settle cleanly (no durable file was ever visible for that
		// seq), so a reset may proceed afterwards.
		if err := RemovePending(r.opts.StateDir); err != nil {
			return errResetRefused
		}
		pendingPtr = nil
		action = ActionStart
	}
	if action != ActionStart || pendingPtr != nil {
		return errResetRefused
	}
	anchor, err := r.CaptureTailAnchor()
	if err != nil {
		return err
	}
	if err := r.fault("reset_commit", "tmp_open"); err != nil {
		return err
	}
	if err := WriteCommitted(r.opts.StateDir, Committed{
		Seq:      committed.Seq,
		Epoch:    committed.Epoch + 1,
		Boundary: BoundarySourceGap,
		Source:   anchor,
	}, r.opts.RunID); err != nil {
		return errWriterFailed
	}
	return nil
}

// RunForever is the service loop: startup, then one cycle per window.
func (r *Reader) RunForever() error {
	if err := r.Startup(); err != nil {
		return err
	}
	for {
		if _, err := r.RunCycle(); err != nil {
			return err
		}
		time.Sleep(time.Duration(WindowSeconds * float64(time.Second)))
	}
}

// entryTimestamp reads the journal clock ONLY: __REALTIME_TIMESTAMP with a
// _SOURCE_REALTIME_TIMESTAMP fallback, in microseconds. In-line text timestamps
// are never trusted or propagated.
func entryTimestamp(entry map[string]any) (float64, bool) {
	for _, field := range []string{"__REALTIME_TIMESTAMP", "_SOURCE_REALTIME_TIMESTAMP"} {
		raw, ok := entry[field]
		if !ok {
			continue
		}
		if _, isBool := raw.(bool); isBool {
			continue
		}
		if text, isStr := raw.(string); isStr {
			if !allDigits(text) {
				continue
			}
			n, err := strconv.ParseInt(text, 10, 64)
			if err != nil {
				continue
			}
			return float64(n) / 1_000_000.0, true
		}
		if n, isInt := asInt(raw); isInt && n > 0 {
			return float64(n) / 1_000_000.0, true
		}
	}
	return 0, false
}

func allDigits(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

// evCandidate is one retained exchange file.
//
// Eviction is ordered by sequence, which is what "oldest first" means for a
// monotonic sequence: seq order IS time order.
type evCandidate struct {
	seq  int64
	size int64
}

// newRunID returns a uuid4-shaped identifier: 32 lowercase hex.
func newRunID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	// version 4, variant RFC 4122 -- cosmetic for a run id, but it keeps the
	// value recognisable in a log.
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	const hex = "0123456789abcdef"
	out := make([]byte, 32)
	for i, b := range buf {
		out[i*2] = hex[b>>4]
		out[i*2+1] = hex[b&0x0f]
	}
	return string(out), nil
}
