package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// journalFixture opens a store on a fresh directory and returns the exchange
// directory beside it.
func journalFixture(t *testing.T) (*Store, string) {
	t.Helper()
	store, outDir, _ := journalFixtureWithClock(t)
	return store, outDir
}

// journalFixtureWithClock also hands back a mutable clock, so retention can be
// driven past the horizon without waiting.
func journalFixtureWithClock(t *testing.T) (*Store, string, *float64) {
	t.Helper()
	root := t.TempDir()
	outDir := filepath.Join(root, "out")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatalf("mkdir out: %v", err)
	}
	now := 1757000000.0
	store, err := Open(Options{
		Dir:            filepath.Join(root, "db"),
		RunID:          "journal",
		MonitorVersion: "journal",
		Clock:          func() float64 { return now },
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(store.Close)
	return store, outDir, &now
}

// exchangeHeader builds a valid header. encoding/json sorts map keys, which is the
// layout the exchange format requires, so a map is enough here.
func exchangeHeader(seq int64) map[string]any {
	return map[string]any{
		"t": "h", "v": 1, "cv": 1, "seq": seq,
		"run": "0123456789abcdef0123456789abcdef", "epoch": 1,
		"boundary": "NONE", "lines": 2, "eligible": 1,
		"info_dropped": 1, "nomatch_dropped": 0, "priority_unusable": 0,
		"pfail": 0, "limited": 0,
	}
}

func exchangeEvent(cls, proto string, port any, dcls any, fp any, n int64) map[string]any {
	return map[string]any{
		"t": "e", "ts": 1757000001.5, "cls": cls, "proto": proto,
		"port": port, "dcls": dcls, "fp": fp, "n": n,
	}
}

// writeExchange writes one valid exchange file.
func writeExchange(t *testing.T, dir string, seq int64, events ...map[string]any) {
	t.Helper()
	body := mustJSON(t, exchangeHeader(seq))
	for _, event := range events {
		body += "\n" + mustJSON(t, event)
	}
	body += "\n"
	path := filepath.Join(dir, "ev-"+formatSeq(seq)+".jsonl")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write exchange %d: %v", seq, err)
	}
}

func writeRaw(t *testing.T, dir string, seq int64, body string) {
	t.Helper()
	path := filepath.Join(dir, "ev-"+formatSeq(seq)+".jsonl")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write raw exchange %d: %v", seq, err)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
}

func formatSeq(seq int64) string {
	if seq == 0 {
		return "0"
	}
	digits := ""
	for seq > 0 {
		digits = string(rune('0'+seq%10)) + digits
		seq /= 10
	}
	return digits
}

// journalCounts reads the continuity row.
func journalCounts(t *testing.T, store *Store) (terminal, lastConsumed, gaps, rejected int64) {
	t.Helper()
	row := store.db.QueryRow("SELECT terminal_seq, COALESCE(last_consumed_seq, -1)," + " gaps_total, rejected_total FROM journal_ingest_state WHERE id = 1")
	if err := row.Scan(&terminal, &lastConsumed, &gaps, &rejected); err != nil {
		t.Fatalf("read continuity row: %v", err)
	}
	return
}

func countRows(t *testing.T, store *Store, table string) int64 {
	t.Helper()
	var n int64
	if err := store.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestJournalIngestAppliesOneFile(t *testing.T) {
	store, outDir := journalFixture(t)
	writeExchange(t, outDir, 1,
		exchangeEvent("dial_timeout", "Reality", 443, "https443", nil, 3))

	result := store.JournalIngest(outDir, 1757000100.0)
	if result.BlockedAt != nil || result.Consumed != 1 || result.Terminal != 1 {
		t.Fatalf("result = %+v, want one consumed file at terminal 1", result)
	}
	terminal, lastConsumed, gaps, rejected := journalCounts(t, store)
	if terminal != 1 || lastConsumed != 1 || gaps != 0 || rejected != 0 {
		t.Fatalf("continuity = %d/%d/%d/%d, want 1/1/0/0",
			terminal, lastConsumed, gaps, rejected)
	}
	if got := countRows(t, store, "journal_runs"); got != 1 {
		t.Fatalf("journal_runs = %d, want 1", got)
	}
	if got := countRows(t, store, "journal_events"); got != 1 {
		t.Fatalf("journal_events = %d, want 1", got)
	}
	// The wire null is mapped to the reviewed database sentinels on the way in.
	var port int64
	var dcls string
	row := store.db.QueryRow("SELECT port, dcls FROM journal_events WHERE seq = 1")
	if err := row.Scan(&port, &dcls); err != nil {
		t.Fatalf("read event: %v", err)
	}
	if port != 443 || dcls != "https443" {
		t.Fatalf("event = %d/%s, want 443/https443", port, dcls)
	}
}

func TestJournalIngestMapsNullSentinels(t *testing.T) {
	store, outDir := journalFixture(t)
	// A dns failure with no destination: port null, dcls null on the wire.
	writeExchange(t, outDir, 1, exchangeEvent("dns", "OTHER", nil, nil, nil, 1))

	if result := store.JournalIngest(outDir, 1757000100.0); result.Consumed != 1 {
		t.Fatalf("result = %+v", result)
	}
	var port int64
	var dcls string
	row := store.db.QueryRow("SELECT port, dcls FROM journal_events WHERE seq = 1")
	if err := row.Scan(&port, &dcls); err != nil {
		t.Fatalf("read event: %v", err)
	}
	if port != 0 || dcls != "NONE" {
		t.Fatalf("sentinels = %d/%s, want 0/NONE", port, dcls)
	}
}

// TestJournalIngestIsIdempotent pins duplicate suppression: the second pass over
// the same directory settles nothing, because every sequence is at or below the
// terminal.
func TestJournalIngestIsIdempotent(t *testing.T) {
	store, outDir := journalFixture(t)
	writeExchange(t, outDir, 1, exchangeEvent("reset", "OTHER", 80, "http80", nil, 1))
	store.JournalIngest(outDir, 1757000100.0)
	second := store.JournalIngest(outDir, 1757000110.0)
	if second.Consumed != 0 || second.Gaps != 0 || second.Rejected != 0 {
		t.Fatalf("second pass settled something: %+v", second)
	}
	if got := countRows(t, store, "journal_events"); got != 1 {
		t.Fatalf("journal_events = %d after two passes, want 1", got)
	}
}

// TestJournalIngestRejectsOnceAndContinues pins the frozen rejection rule: a
// schema-invalid file settles ONCE, never re-read, and a valid file after it
// records NO gap.
func TestJournalIngestRejectsOnceAndContinues(t *testing.T) {
	store, outDir := journalFixture(t)
	writeExchange(t, outDir, 1, exchangeEvent("reset", "OTHER", 80, "http80", nil, 1))
	writeRaw(t, outDir, 2, "not json\n")
	writeExchange(t, outDir, 3, exchangeEvent("dns", "OTHER", nil, nil, nil, 1))

	result := store.JournalIngest(outDir, 1757000100.0)
	if result.Rejected != 1 || result.Consumed != 2 || result.Gaps != 0 {
		t.Fatalf("result = %+v, want rejected 1 consumed 2 gaps 0", result)
	}
	terminal, _, gaps, rejected := journalCounts(t, store)
	if terminal != 3 || gaps != 0 || rejected != 1 {
		t.Fatalf("continuity = terminal %d gaps %d rejected %d, want 3/0/1",
			terminal, gaps, rejected)
	}
	var kind, code string
	var seq int64
	row := store.db.QueryRow("SELECT kind, seq, code FROM journal_ingest_audit")
	if err := row.Scan(&kind, &seq, &code); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if kind != "rejected" || seq != 2 || code != "exchange_bad_json" {
		t.Fatalf("audit = %s/%d/%s, want rejected/2/exchange_bad_json", kind, seq, code)
	}
	// A second pass must not re-reject: the terminal is already past it.
	second := store.JournalIngest(outDir, 1757000110.0)
	if second.Rejected != 0 {
		t.Fatalf("second pass re-rejected: %+v", second)
	}
}

// TestJournalIngestCountsGapOnce pins discovery-time gap settlement: the whole
// skipped interval is counted once and a late arrival below the terminal is
// ignored rather than re-counted.
func TestJournalIngestCountsGapOnce(t *testing.T) {
	store, outDir := journalFixture(t)
	writeExchange(t, outDir, 4, exchangeEvent("reset", "OTHER", 80, "http80", nil, 1))

	result := store.JournalIngest(outDir, 1757000100.0)
	if result.Gaps != 3 || result.Consumed != 1 {
		t.Fatalf("result = %+v, want gaps 3 consumed 1", result)
	}
	if got := countRows(t, store, "journal_ingest_audit"); got != 3 {
		t.Fatalf("audit rows = %d, want one per skipped sequence", got)
	}
	// The late file arrives below the terminal: it is ignored, never re-counted
	// and never retracted.
	writeExchange(t, outDir, 2, exchangeEvent("dns", "OTHER", nil, nil, nil, 1))
	second := store.JournalIngest(outDir, 1757000110.0)
	if second.Gaps != 0 || second.Consumed != 0 {
		t.Fatalf("late arrival was settled: %+v", second)
	}
	_, _, gaps, _ := journalCounts(t, store)
	if gaps != 3 {
		t.Fatalf("gaps = %d after late arrival, want 3", gaps)
	}
}

// TestJournalIngestUnreadableDirIsNotACleanPass pins B7-B on the storage side.
func TestJournalIngestUnreadableDirIsNotACleanPass(t *testing.T) {
	store, outDir := journalFixture(t)
	writeExchange(t, outDir, 1, exchangeEvent("reset", "OTHER", 80, "http80", nil, 1))
	store.JournalIngest(outDir, 1757000100.0)
	terminal, _, _, _ := journalCounts(t, store)

	missing := filepath.Join(filepath.Dir(outDir), "gone")
	result := store.JournalIngest(missing, 1757000110.0)
	if result.ContractAvailable {
		t.Fatalf("an unreadable directory was reported as available: %+v", result)
	}
	after, _, _, _ := journalCounts(t, store)
	if after != terminal {
		t.Fatalf("terminal moved on an unreadable directory: %d -> %d", terminal, after)
	}
	health := store.Health()
	if health.LastErrorCode != CodeExchangeUnreadable {
		t.Fatalf("health code = %q, want %q", health.LastErrorCode, CodeExchangeUnreadable)
	}
}

// TestJournalIngestApplyFailureBlocksWithoutAdvancing pins that a failed
// settlement writes nothing and does not let a higher sequence leapfrog it.
//
// The failure is induced with a row that a restore or a manual repair could
// really leave behind: a journal_runs row already occupying the sequence the
// incoming file needs. The exchange itself is valid, so the block comes from the
// storage transaction, which is the boundary this test is about.
func TestJournalIngestApplyFailureBlocksWithoutAdvancing(t *testing.T) {
	store, outDir := journalFixture(t)
	writeExchange(t, outDir, 1, exchangeEvent("reset", "OTHER", 80, "http80", nil, 1))
	writeExchange(t, outDir, 2, exchangeEvent("dns", "OTHER", nil, nil, nil, 1))
	if _, err := store.db.Exec("INSERT INTO journal_runs (seq, run, source_epoch," + " boundary, lines, eligible, info_dropped, nomatch_dropped," + " priority_unusable, pfail, limited, first_ts, last_ts, record_count," + " event_count, ingested_epoch, ingested_at)" + " VALUES (2, 'ffffffffffffffffffffffffffffffff', 1, 'NONE', 0, 0, 0, 0," + " 0, 0, 0, NULL, NULL, 0, 0, 1757000000.0, '2026-12-05T00:00:00Z')"); err != nil {
		t.Fatalf("seed conflicting run: %v", err)
	}

	result := store.JournalIngest(outDir, 1757000100.0)
	if result.BlockedAt == nil || *result.BlockedAt != 2 {
		t.Fatalf("result = %+v, want blocked at 2", result)
	}
	if result.Consumed != 1 {
		t.Fatalf("consumed = %d, want only the first file", result.Consumed)
	}
	terminal, _, _, _ := journalCounts(t, store)
	if terminal != 1 {
		t.Fatalf("terminal = %d, want 1 (the blocked file settled nothing)", terminal)
	}
	// No event rows for the blocked sequence, and the terminal did not move past
	// it: the retry next pass will re-encounter the same file.
	var blocked int64
	if err := store.db.QueryRow("SELECT COUNT(*) FROM journal_events WHERE seq = 2").Scan(&blocked); err != nil {
		t.Fatalf("count blocked events: %v", err)
	}
	if blocked != 0 {
		t.Fatalf("blocked sequence wrote %d event rows", blocked)
	}
	if health := store.Health(); health.LastErrorCode != CodeIngestApplyFailed {
		t.Fatalf("health code = %q, want %q", health.LastErrorCode, CodeIngestApplyFailed)
	}
}

// TestJournalStatusProjectsContinuity pins the sanitised read surface, including
// the heartbeat vocabulary.
func TestJournalStatusProjectsContinuity(t *testing.T) {
	store, outDir := journalFixture(t)
	clock := func() float64 { return 1757000100.0 }

	status := store.JournalStatus(outDir, clock)
	if !status.Enabled || !status.ExchangeDirConfigured {
		t.Fatalf("status = %+v, want enabled and configured", status)
	}
	if status.Reader.Status != "absent" {
		t.Fatalf("reader status = %q, want absent", status.Reader.Status)
	}

	writeExchange(t, outDir, 1, exchangeEvent("reset", "OTHER", 80, "http80", nil, 1))
	store.JournalIngest(outDir, clock())
	status = store.JournalStatus(outDir, clock)
	if status.TerminalSeq != 1 || status.LastConsumedSeq == nil || *status.LastConsumedSeq != 1 {
		t.Fatalf("status = %+v, want terminal 1", status)
	}

	// A fresh heartbeat.
	if err := os.WriteFile(filepath.Join(outDir, JournalHBName),
		[]byte(`{"seq":1,"ts":1757000090}`+"\n"), 0o600); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}
	status = store.JournalStatus(outDir, clock)
	if status.Reader.Status != "fresh" || status.Reader.Seq == nil || *status.Reader.Seq != 1 {
		t.Fatalf("reader = %+v, want fresh seq 1", status.Reader)
	}
	// The same file past the threshold is stale, with no other input.
	status = store.JournalStatus(outDir, func() float64 { return 1757000090.0 + JournalHBStaleSeconds + 1 })
	if status.Reader.Status != "stale" {
		t.Fatalf("reader = %+v, want stale", status.Reader)
	}
	// A malformed heartbeat is invalid, never "fresh".
	if err := os.WriteFile(filepath.Join(outDir, JournalHBName), []byte("nope"), 0o600); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}
	if got := store.JournalStatus(outDir, clock).Reader.Status; got != "invalid" {
		t.Fatalf("reader status = %q, want invalid", got)
	}
	// A disabled surface is distinct from an absent heartbeat.
	disabled := store.JournalStatus("", clock)
	if disabled.Reader.Status != "disabled" || disabled.ExchangeDirConfigured {
		t.Fatalf("disabled = %+v", disabled)
	}
}

// TestJournalRetentionPrunesRunsButNeverContinuity pins that journal runs age out
// with the rest of the timeline while the continuity row is permanent.
func TestJournalRetentionPrunesRunsButNeverContinuity(t *testing.T) {
	store, outDir, now := journalFixtureWithClock(t)
	writeExchange(t, outDir, 1, exchangeEvent("reset", "OTHER", 80, "http80", nil, 1))
	store.JournalIngest(outDir, *now)
	if got := countRows(t, store, "journal_runs"); got != 1 {
		t.Fatalf("journal_runs = %d, want 1", got)
	}
	// Advance past the retention horizon and run cleanup.
	*now += store.opts.RetentionSeconds + 60
	store.Cleanup()
	if got := countRows(t, store, "journal_runs"); got != 0 {
		t.Fatalf("journal_runs = %d after retention, want 0", got)
	}
	if got := countRows(t, store, "journal_events"); got != 0 {
		t.Fatalf("journal_events = %d after cascade, want 0", got)
	}
	terminal, _, _, _ := journalCounts(t, store)
	if terminal != 1 {
		t.Fatalf("continuity row was pruned: terminal = %d", terminal)
	}
}
