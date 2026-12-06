package journal

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// State file names. state/ holds exactly the authoritative committed, the
// in-flight pending, the HMAC key, and transient scratch.
const (
	CommittedName = "committed"
	PendingName   = "pending"
	ScratchInfix  = ".tmp-"
	HBName        = "hb"
)

// sinceFormRe is the already-normalised journalctl timestamp shape. The regex is
// only the shape check; SinceValue also proves the date exists, so 2026-02-30 is
// rejected rather than passed to journalctl.
var sinceFormRe = regexp.MustCompile(`\A\p{Nd}{4}-\p{Nd}{2}-\p{Nd}{2} \p{Nd}{2}:\p{Nd}{2}:\p{Nd}{2}\z`)

// Boundary markers.
const (
	BoundaryNone      = "NONE"
	BoundaryColdStart = "COLD_START"
	BoundarySourceGap = "SOURCE_GAP"
)

// Source is the reader's position in the journal: either an opaque cursor or a
// normalised since-timestamp. Only the committed state may hold `since`; a
// pending state is always cursor-only, because a batch only exists once at least
// one cursor was read.
type Source struct {
	Mode  string // "cursor" | "since"
	Value string
}

// Committed is the SOLE settled authority.
type Committed struct {
	Seq      int64
	Epoch    int64
	Boundary string
	Source   Source
}

// Pending is the in-flight batch: everything needed to finish a commit after a
// crash, and nothing that could be mistaken for settled state.
type Pending struct {
	Run       string
	Seq       int64
	Epoch     int64
	Boundary  string
	SourceEnd Source
}

// Recovery actions returned by EvaluateRecovery.
const (
	ActionStart           = "start"
	ActionFinishCommit    = "finish_commit"
	ActionRepoll          = "repoll"
	ActionFailClosed      = "fail_closed"
	ActionFirstActivation = "first_activation"
)

// fsyncDir flushes a directory entry. On non-POSIX platforms there is no
// equivalent and no directory-entry journaling to flush, so the step is a no-op;
// CI enforces the real behaviour on the Linux baselines.
func fsyncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	handle, err := os.Open(path)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// ValidateSource checks a source object's grammar.
func ValidateSource(source Source, cursorModeOnly bool) bool {
	switch source.Mode {
	case "cursor":
		return ValidateCursor(source.Value)
	case "since":
		if cursorModeOnly {
			return false
		}
		if !sinceFormRe.MatchString(source.Value) {
			return false
		}
		_, err := time.Parse("2006-01-02 15:04:05", source.Value)
		return err == nil
	}
	return false
}

// ValidateCommitted applies the full grammar. Any deviation is state corruption
// at load, never a repair.
func ValidateCommitted(c Committed) bool {
	if c.Seq < 0 {
		return false
	}
	if c.Epoch < 1 {
		return false
	}
	if !contains(Boundaries, c.Boundary) {
		return false
	}
	return ValidateSource(c.Source, false)
}

// ValidatePending applies the pending grammar.
func ValidatePending(p Pending) bool {
	if !RunRe.MatchString(p.Run) {
		return false
	}
	if p.Seq < 1 || p.Epoch < 1 {
		return false
	}
	if !contains(Boundaries, p.Boundary) {
		return false
	}
	return ValidateSource(p.SourceEnd, true)
}

// Step4Committed is the ONE logical step-4 projection, used by both the original
// cycle and recovery row 2: settle the batch, clear the boundary to NONE, and
// convert since->cursor by taking the source from the pending end cursor.
//
// Having exactly one implementation is what makes the transition exactly-once
// across crashes: a recovery that computed the projection differently would
// produce a committed state the original cycle never would have.
func Step4Committed(p Pending) Committed {
	return Committed{Seq: p.Seq, Epoch: p.Epoch, Boundary: BoundaryNone, Source: p.SourceEnd}
}

// EncodeCommitted renders the committed JSON exactly as the oracle does:
// compact separators, sorted keys.
func EncodeCommitted(c Committed) ([]byte, error) {
	return encodeObject(sortedObject(
		"v", pyval.VInt(1),
		"seq", pyval.VInt(c.Seq),
		"epoch", pyval.VInt(c.Epoch),
		"boundary", pyval.VString(c.Boundary),
		"source", sourceValue(c.Source),
	))
}

// EncodePending renders the pending JSON.
func EncodePending(p Pending) ([]byte, error) {
	return encodeObject(sortedObject(
		"v", pyval.VInt(1),
		"run", pyval.VString(p.Run),
		"seq", pyval.VInt(p.Seq),
		"epoch", pyval.VInt(p.Epoch),
		"boundary", pyval.VString(p.Boundary),
		"source_end", sourceValue(p.SourceEnd),
	))
}

func sourceValue(s Source) *pyval.Value {
	return pyval.VObject("mode", pyval.VString(s.Mode), "value", pyval.VString(s.Value))
}

// WriteCommitted atomically replaces the committed state via the C1 recipe:
// write X.tmp-<run> -> flush+fsync -> rename -> fsync(state dir).
func WriteCommitted(stateDir string, c Committed, runTag string) error {
	if !ValidateCommitted(c) {
		return errors.New("committed_invalid")
	}
	payload, err := EncodeCommitted(c)
	if err != nil {
		return err
	}
	return durableWrite(stateDir, CommittedName, payload, runTag)
}

// WritePending atomically writes the pending state. This is step 2 of the cycle:
// fully durable, state dir fsynced, BEFORE any exchange-file write begins.
func WritePending(stateDir string, p Pending) error {
	if !ValidatePending(p) {
		return errors.New("pending_invalid")
	}
	payload, err := EncodePending(p)
	if err != nil {
		return err
	}
	return durableWrite(stateDir, PendingName, payload, p.Run)
}

// RemovePending unlinks pending and fsyncs the directory (C1 step 5).
func RemovePending(stateDir string) error {
	path := filepath.Join(stateDir, PendingName)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return errors.New("state_write_failed")
	}
	return fsyncDir(stateDir)
}

// durableWrite is the single state-write recipe. Every state mutation goes
// through it, so the durability argument is made once.
func durableWrite(dir, name string, payload []byte, runTag string) error {
	tmp := filepath.Join(dir, name+ScratchInfix+runTag)
	final := filepath.Join(dir, name)
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return errors.New("state_write_failed")
	}
	if _, err := file.Write(payload); err != nil {
		file.Close()
		silentUnlink(tmp)
		return errors.New("state_write_failed")
	}
	if err := file.Sync(); err != nil {
		file.Close()
		silentUnlink(tmp)
		return errors.New("state_write_failed")
	}
	if err := file.Close(); err != nil {
		silentUnlink(tmp)
		return errors.New("state_write_failed")
	}
	if err := os.Rename(tmp, final); err != nil {
		silentUnlink(tmp)
		return errors.New("state_write_failed")
	}
	if err := fsyncDir(dir); err != nil {
		return errors.New("state_write_failed")
	}
	return nil
}

func silentUnlink(path string) {
	_ = os.Remove(path)
}

// LoadCommitted reads the committed state. Absent is (zero, false, nil); present
// but unreadable or invalid is an error, never a default.
func LoadCommitted(stateDir string) (Committed, bool, error) {
	obj, present, err := loadJSON(filepath.Join(stateDir, CommittedName))
	if err != nil {
		return Committed{}, false, err
	}
	if !present {
		return Committed{}, false, nil
	}
	c, ok := parseCommitted(obj)
	if !ok {
		return Committed{}, false, errors.New("committed_invalid")
	}
	return c, true, nil
}

// LoadPending reads the pending state.
func LoadPending(stateDir string) (Pending, bool, error) {
	obj, present, err := loadJSON(filepath.Join(stateDir, PendingName))
	if err != nil {
		return Pending{}, false, err
	}
	if !present {
		return Pending{}, false, nil
	}
	p, ok := parsePending(obj)
	if !ok {
		return Pending{}, false, errors.New("pending_invalid")
	}
	return p, true, nil
}

// loadJSON returns (object, present, error). Absent is a clean zero; anything
// that exists but cannot be read or parsed is fail-closed.
func loadJSON(path string) (map[string]any, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	obj, ok := DecodeJSONObject(string(raw))
	if !ok {
		return nil, false, errors.New("state_unparsable")
	}
	return obj, true, nil
}

// parseCommitted converts a decoded object to Committed, enforcing the exact key
// set. An extra key is a shape this reader never wrote, so it is corruption.
func parseCommitted(obj map[string]any) (Committed, bool) {
	if len(obj) != 5 {
		return Committed{}, false
	}
	for _, key := range []string{"v", "seq", "epoch", "boundary", "source"} {
		if _, ok := obj[key]; !ok {
			return Committed{}, false
		}
	}
	if v, ok := asInt(obj["v"]); !ok || v != 1 {
		return Committed{}, false
	}
	seq, ok := asInt(obj["seq"])
	if !ok {
		return Committed{}, false
	}
	epoch, ok := asInt(obj["epoch"])
	if !ok {
		return Committed{}, false
	}
	boundary, ok := obj["boundary"].(string)
	if !ok {
		return Committed{}, false
	}
	source, ok := parseSource(obj["source"])
	if !ok {
		return Committed{}, false
	}
	c := Committed{Seq: seq, Epoch: epoch, Boundary: boundary, Source: source}
	if !ValidateCommitted(c) {
		return Committed{}, false
	}
	return c, true
}

func parsePending(obj map[string]any) (Pending, bool) {
	if len(obj) != 6 {
		return Pending{}, false
	}
	for _, key := range []string{"v", "run", "seq", "epoch", "boundary", "source_end"} {
		if _, ok := obj[key]; !ok {
			return Pending{}, false
		}
	}
	if v, ok := asInt(obj["v"]); !ok || v != 1 {
		return Pending{}, false
	}
	run, ok := obj["run"].(string)
	if !ok {
		return Pending{}, false
	}
	seq, ok := asInt(obj["seq"])
	if !ok {
		return Pending{}, false
	}
	epoch, ok := asInt(obj["epoch"])
	if !ok {
		return Pending{}, false
	}
	boundary, ok := obj["boundary"].(string)
	if !ok {
		return Pending{}, false
	}
	source, ok := parseSource(obj["source_end"])
	if !ok {
		return Pending{}, false
	}
	p := Pending{Run: run, Seq: seq, Epoch: epoch, Boundary: boundary, SourceEnd: source}
	if !ValidatePending(p) {
		return Pending{}, false
	}
	return p, true
}

func parseSource(raw any) (Source, bool) {
	obj, ok := raw.(map[string]any)
	if !ok || len(obj) != 2 {
		return Source{}, false
	}
	mode, modeOK := obj["mode"].(string)
	value, valueOK := obj["value"].(string)
	if !modeOK || !valueOK {
		return Source{}, false
	}
	return Source{Mode: mode, Value: value}, true
}

// CleanScratch removes abandoned scratch artifacts before recovery evaluates:
// state `*.tmp-*`, out `*.tmp-*` and out `*.part`. They are non-terminal by
// construction and are never the object of a trust decision. It returns how many
// were removed.
func CleanScratch(stateDir, outDir string) int {
	removed := 0
	for _, dir := range []string{stateDir, outDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		dirty := false
		for _, entry := range entries {
			name := entry.Name()
			if strings.Contains(name, ScratchInfix) || strings.HasSuffix(name, ".part") {
				silentUnlink(filepath.Join(dir, name))
				removed++
				dirty = true
			}
		}
		if dirty {
			_ = fsyncDir(dir)
		}
	}
	return removed
}

// EVFilename is the exchange filename for a sequence.
func EVFilename(seq int64) string { return "ev-" + formatInt(seq) + ".jsonl" }

// DurableEVSeqs is the set of sequences backed by durable exchange files
// matching the strict filename grammar. `.part` scratch is excluded by shape.
func DurableEVSeqs(outDir string) map[int64]struct{} {
	seqs := map[int64]struct{}{}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return seqs
	}
	for _, entry := range entries {
		match := FilenameRe.FindStringSubmatch(entry.Name())
		if match == nil {
			continue
		}
		seq, ok := parseSeq(match[1])
		if !ok {
			continue
		}
		path := filepath.Join(outDir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		// A symlink or directory wearing the ev grammar is not durable
		// evidence; the oracle excludes it here and re-checks at open.
		if !info.Mode().IsRegular() {
			continue
		}
		seqs[seq] = struct{}{}
	}
	return seqs
}

// HeaderMatches is the recovery row-2 identity check: the durable file's header
// must itself validate AND carry the pending run and sequence. It is mutual
// agreement, never equality with the CURRENT process run -- a restart is
// precisely the case this exists for.
func HeaderMatches(outDir string, seq int64, expectRun string, expectSeq int64) bool {
	raw, err := os.ReadFile(filepath.Join(outDir, EVFilename(seq)))
	if err != nil {
		return false
	}
	first := raw
	if idx := strings.IndexByte(string(raw), '\n'); idx >= 0 {
		first = raw[:idx]
	}
	obj, ok := DecodeJSONObject(string(first))
	if !ok || !ValidateHeader(obj) {
		return false
	}
	gotSeq, seqOK := asInt(obj["seq"])
	gotRun, runOK := obj["run"].(string)
	return seqOK && runOK && gotSeq == expectSeq && gotRun == expectRun
}

// EvaluateRecovery is the startup table.
//
//	1 start             settled state, nothing in flight
//	2 finish_commit     a durable ev-N exists whose header agrees with pending
//	3 repoll            pending exists but no durable file for its seq
//	4 repoll            stale pending (seq <= committed.seq)
//	5 fail_closed       pending leaps past committed.seq+1
//	6 fail_closed       durable ev-(seq+1) with no pending, or header disagreement
//	7 first_activation  nothing at all
//	8 fail_closed       unreachable state (ev above seq+1, pending without committed)
//
// Row 4 is reported as repoll because the caller unlinks pending via the recipe
// and then proceeds as row 1.
func EvaluateRecovery(committed *Committed, pending *Pending, durableSeqs map[int64]struct{}, outDir string) (int, string) {
	if committed == nil {
		if pending == nil && len(durableSeqs) == 0 {
			return 7, ActionFirstActivation
		}
		return 8, ActionFailClosed
	}
	cs := committed.Seq
	_, evNext := durableSeqs[cs+1]
	hasAboveNext := func() bool {
		for seq := range durableSeqs {
			if seq > cs+1 {
				return true
			}
		}
		return false
	}
	if pending == nil {
		if evNext {
			return 6, ActionFailClosed
		}
		if hasAboveNext() {
			// Visible ev above committed.seq+1 is unreachable except via a
			// lost committed replacement -- corrupt by definition.
			return 8, ActionFailClosed
		}
		return 1, ActionStart
	}
	if pending.Seq <= cs {
		return 4, ActionRepoll
	}
	if pending.Seq > cs+1 {
		return 5, ActionFailClosed
	}
	if hasAboveNext() {
		return 8, ActionFailClosed
	}
	if !evNext {
		return 3, ActionRepoll
	}
	if HeaderMatches(outDir, cs+1, pending.Run, pending.Seq) {
		return 2, ActionFinishCommit
	}
	return 6, ActionFailClosed
}

// sortedObject builds a pyval object with keys inserted in sorted order, which
// is exactly what json.dumps(sort_keys=True) emits. Insertion order IS the
// output order, so this is the whole of sort_keys.
func sortedObject(pairs ...any) *pyval.Value {
	keys := make([]string, 0, len(pairs)/2)
	values := map[string]*pyval.Value{}
	for i := 0; i+1 < len(pairs); i += 2 {
		key, _ := pairs[i].(string)
		value, _ := pairs[i+1].(*pyval.Value)
		keys = append(keys, key)
		values[key] = value
	}
	sort.Strings(keys)
	sorted := make([]any, 0, len(pairs))
	for _, key := range keys {
		sorted = append(sorted, key, values[key])
	}
	return pyval.VObject(sorted...)
}

// encodeObject serialises an object with the oracle's compact separators.
func encodeObject(obj *pyval.Value) ([]byte, error) {
	return pyval.Encode(obj, pyval.Compact)
}

// formatInt renders a sequence number the way Python's "%d" does.
func formatInt(n int64) string { return strconv.FormatInt(n, 10) }

// parseSeq parses a filename sequence group. The grammar already bounds it to 20
// digits, but a value past int64 is still refused rather than wrapped.
func parseSeq(digits string) (int64, bool) {
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
