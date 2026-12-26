package history

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/journal"
)

// Journal ingest defaults, mirroring the oracle.
const (
	// JournalDefaultExchangeDir is the reader-owned exchange directory.
	JournalDefaultExchangeDir = "/var/lib/sbox-journal/out"
	// JournalIngestIntervalSeconds is one pass per reader poll window: the
	// reader writes a file at most once per window, so faster polling proves
	// nothing and only costs a directory scan.
	JournalIngestIntervalSeconds = 10.0
	// JournalHBStaleSeconds is the frozen heartbeat staleness bound. Reader
	// staleness is derived from this file's age and NOTHING else; never re-tune
	// the number here without changing the reader contract too.
	JournalHBStaleSeconds = 180.0
	// JournalHBMaxBytes bounds the heartbeat file the Monitor will read.
	JournalHBMaxBytes = 4096
	// JournalHBName is the heartbeat filename.
	JournalHBName = "hb"
)

// journalPlane is the journal ingest subsystem's own degraded state.
//
// It exists as a separate field rather than reusing the store-level degraded flag
// because the two answer different questions and must be able to disagree: the
// store-level flag says "the ordinary sample write path is unhealthy", this one says
// "journal ingest is unhealthy". Health() composes them; the writers below keep them
// independent, so neither can clear the other.
type journalPlane struct {
	degraded      bool
	lastErrorCode string
}

// JournalIngestResult is one ingest pass, as the health surface reports it.
type JournalIngestResult struct {
	Consumed  int64
	Gaps      int64
	Rejected  int64
	BlockedAt *int64
	Terminal  int64
	// ContractAvailable is false when the caller has no exchange directory
	// configured; the pass is then a no-op rather than a failure.
	ContractAvailable bool
}

// JournalStatus is the sanitised journal read surface.
//
// Nothing here can echo a path, a filename, a cursor or file content. The
// heartbeat status is a closed vocabulary, not a message.
type JournalStatus struct {
	Enabled                bool
	ContractAvailable      bool
	ExchangeDirConfigured  bool
	ExchangeDirProvisioned bool
	TerminalSeq            int64
	// LastConsumedSeq is a pointer because the column is NULL until the first
	// file settles, and "never consumed anything" is not the same as "consumed
	// sequence 0".
	LastConsumedSeq *int64
	GapsTotal       int64
	RejectedTotal   int64
	BlockedAt       *int64
	// Degraded and LastErrorCode are the journal's OWN plane, reported here so a
	// reader does not have to infer ingest health from counters. Health() composes
	// them with the ordinary and probe planes; this field set keeps the journal's
	// contribution separately visible.
	Degraded      bool
	LastErrorCode string
	Reader        JournalReaderStatus
}

// JournalReaderStatus is the reader-availability projection, derived only from the
// heartbeat file's age.
type JournalReaderStatus struct {
	Status                string // disabled|absent|unreadable|invalid|fresh|stale
	Seq                   *int64
	AgeSeconds            *float64
	StaleThresholdSeconds float64
}

// JournalIngest runs one ingest pass against the store's database.
//
// The exchange directory is a parameter rather than a field so that "no directory
// configured" is representable and distinct from "configured but empty". The two
// must never collapse: one is a disabled feature, the other is a clean pass over
// storage the Monitor actually read.
//
// Every settlement is its own transaction that also carries the terminal advance,
// so a crash anywhere leaves zero rows and zero movement. Re-encountering a
// sequence at or below the terminal is a no-op, which is what makes the retry
// safe.
func (s *Store) JournalIngest(exchangeDir string, now float64) JournalIngestResult {
	result := JournalIngestResult{ContractAvailable: exchangeDir != ""}
	if exchangeDir == "" {
		return result
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		result.ContractAvailable = false
		return result
	}
	state, err := s.journalStateLocked()
	if err != nil {
		s.recordJournalFailure(CodeReadFailed)
		result.ContractAvailable = false
		return result
	}
	result.Terminal = state.terminal
	result.ContractAvailable = true

	settled, err := journal.Settle(exchangeDir, state.terminal, journal.SettleHooks{
		Apply: func(header map[string]any, records []map[string]any, seq int64) error {
			return s.journalApplyLocked(header, records, seq, now)
		},
		Gap: func(fromSeq, toSeq int64) error {
			return s.journalGapLocked(fromSeq, toSeq, now)
		},
		Rejected: func(seq int64, code string) error {
			return s.journalRejectedLocked(seq, code, now)
		},
	})
	if err != nil {
		// The exchange directory could not be enumerated. Nothing settled, no gap
		// and no rejection was counted, and the caller must NOT read this as a
		// clean pass: it is storage the Monitor never looked at.
		s.recordJournalFailure(CodeExchangeUnreadable)
		result.ContractAvailable = false
		return result
	}
	result.Consumed = settled.Consumed
	result.Gaps = settled.Gaps
	result.Rejected = settled.Rejected
	result.BlockedAt = settled.BlockedAt
	result.Terminal = settled.Terminal
	if settled.BlockedAt != nil {
		s.recordJournalFailure(CodeIngestApplyFailed)
		return result
	}
	// The explicit recovery condition, and the ONLY one: a pass that completed with
	// nothing blocked. Not a settlement (a single applied file says nothing about
	// the file after it), and certainly not an ordinary sample write -- which is
	// why this state lives on its own plane.
	s.clearJournalFailure()
	return result
}

// clearJournalFailure records a clean pass. It touches only the journal plane.
func (s *Store) clearJournalFailure() {
	s.journal.degraded = false
	s.journal.lastErrorCode = ""
}

// recordJournalFailure degrades the journal plane and nothing else.
//
// It DOES bump the shared failure count: that counter answers "how many writes
// went wrong in this process", which a journal fault genuinely is. It does not
// touch the ordinary write path's degraded flag or last_error_code, so a sample
// write later in the same publication cannot swallow an ingest failure.
func (s *Store) recordJournalFailure(code string) {
	s.failureCount++
	s.journal.degraded = true
	s.journal.lastErrorCode = code
}

// journalState is the continuity row.
type journalState struct {
	terminal     int64
	lastConsumed *int64
	gaps         int64
	rejected     int64
}

func (s *Store) journalStateLocked() (journalState, error) {
	var state journalState
	var lastConsumed sql.NullInt64
	row := s.db.QueryRow("SELECT terminal_seq, last_consumed_seq, gaps_total," + " rejected_total FROM journal_ingest_state WHERE id = 1")
	if err := row.Scan(&state.terminal, &lastConsumed, &state.gaps, &state.rejected); err != nil {
		// The open-time shape gate guarantees this row. Its absence mid-run is a
		// hostile mutation, so it fails closed and mutates nothing rather than
		// being silently recreated.
		return journalState{}, err
	}
	if lastConsumed.Valid {
		value := lastConsumed.Int64
		state.lastConsumed = &value
	}
	return state, nil
}

// journalApplyLocked is THE exactly-once boundary: event rows AND the terminal
// advance commit together.
func (s *Store) journalApplyLocked(header map[string]any, records []map[string]any, seq int64, now float64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	firstTS, lastTS, haveTS := 0.0, 0.0, false
	var eventCount int64
	for _, record := range records {
		ts, _ := numeric(record["ts"])
		if !haveTS {
			firstTS, lastTS, haveTS = ts, ts, true
		} else {
			if ts < firstTS {
				firstTS = ts
			}
			if ts > lastTS {
				lastTS = ts
			}
		}
		n, _ := integer(record["n"])
		eventCount += n
	}
	var firstValue, lastValue any
	if haveTS {
		firstValue, lastValue = firstTS, lastTS
	}
	if _, err := tx.Exec("INSERT INTO journal_runs (seq, run, source_epoch,"+" boundary, lines, eligible, info_dropped, nomatch_dropped,"+" priority_unusable, pfail, limited, first_ts, last_ts, record_count,"+" event_count, ingested_epoch, ingested_at)"+" VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		seq, text(header["run"]), integerOr(header["epoch"], 0),
		text(header["boundary"]), integerOr(header["lines"], 0),
		integerOr(header["eligible"], 0), integerOr(header["info_dropped"], 0),
		integerOr(header["nomatch_dropped"], 0),
		integerOr(header["priority_unusable"], 0), integerOr(header["pfail"], 0),
		integerOr(header["limited"], 0), firstValue, lastValue, len(records),
		eventCount, now, isoSeconds(now)); err != nil {
		return err
	}
	statement, err := tx.Prepare("INSERT INTO journal_events (seq, ts, cls, proto," + " port, dcls, fp, n) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
	if err != nil {
		return err
	}
	defer statement.Close()
	for _, record := range records {
		ts, _ := numeric(record["ts"])
		// The database maps the wire null to the reviewed sentinels: 0 for the
		// port and 'NONE' for the destination class. The exchange keeps null.
		port := int64(0)
		if record["port"] != nil {
			port, _ = integer(record["port"])
		}
		dcls := "NONE"
		if value, ok := record["dcls"].(string); ok && value != "" {
			dcls = value
		}
		var fp any
		if value, ok := record["fp"].(string); ok && value != "" {
			fp = value
		}
		if _, err := statement.Exec(seq, ts, text(record["cls"]),
			text(record["proto"]), port, dcls, fp,
			integerOr(record["n"], 0)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE journal_ingest_state SET terminal_seq = ?,"+" last_consumed_seq = ?, updated_epoch = ? WHERE id = 1",
		seq, seq, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// journalGapLocked settles a discovered missing interval exactly once.
func (s *Store) journalGapLocked(fromSeq, toSeq int64, now float64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	statement, err := tx.Prepare("INSERT INTO journal_ingest_audit (epoch, kind," + " seq, code) VALUES (?, 'gap', ?, 'sequence_gap')")
	if err != nil {
		return err
	}
	for seq := fromSeq; seq < toSeq; seq++ {
		if _, err := statement.Exec(now, seq); err != nil {
			statement.Close()
			return err
		}
	}
	statement.Close()
	if _, err := tx.Exec("UPDATE journal_ingest_state SET terminal_seq = ?,"+" gaps_total = gaps_total + ?, updated_epoch = ? WHERE id = 1",
		toSeq-1, toSeq-fromSeq, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// journalRejectedLocked settles one terminally rejected file.
//
// The code is stored UNMODIFIED: the database CHECK already restricts it to the
// closed vocabulary, so a code outside that mirror fails the settlement
// fail-closed instead of being truncated into a lie.
func (s *Store) journalRejectedLocked(seq int64, code string, now float64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.Exec("INSERT INTO journal_ingest_audit (epoch, kind, seq,"+" code) VALUES (?, 'rejected', ?, ?)", now, seq, code); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE journal_ingest_state SET terminal_seq = ?,"+" rejected_total = rejected_total + 1, updated_epoch = ? WHERE id = 1",
		seq, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// JournalStatus projects the journal surface. It never raises and never echoes
// content.
func (s *Store) JournalStatus(exchangeDir string, clock func() float64) JournalStatus {
	status := JournalStatus{
		ContractAvailable:     exchangeDir != "",
		ExchangeDirConfigured: exchangeDir != "",
	}
	status.ExchangeDirProvisioned = exchangeProvisioned(exchangeDir)
	status.Reader = ReaderHeartbeat(exchangeDir, clock)

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return status
	}
	state, err := s.journalStateLocked()
	if err != nil {
		s.recordJournalFailure(CodeReadFailed)
		return status
	}
	status.Enabled = true
	status.TerminalSeq = state.terminal
	status.LastConsumedSeq = state.lastConsumed
	status.GapsTotal = state.gaps
	status.RejectedTotal = state.rejected
	// The journal's own plane, read under the same lock as the counters so the two
	// cannot disagree within one projection.
	status.Degraded = s.journal.degraded
	status.LastErrorCode = s.journal.lastErrorCode
	return status
}

// exchangeProvisioned reports whether the PARENT of the exchange directory is a
// readable directory.
//
// It is a sanitised boolean on purpose: it distinguishes "this host never
// activated the reader" from "provisioned storage that is currently unreadable"
// without echoing a path. The parent is what matters, because a root-owned parent
// that this identity can stat is exactly the production shape where out/ itself is
// unreachable.
// ExchangeProvisioned reports whether a reader data root exists for this
// exchange directory.
//
// It is exported because the publication gate needs the same fact the status
// surface reports: a host that never activated the journal reader must not
// consume a cadence stamp, and must not perform the "clean pass" that would
// clear a real journal degradation.
func ExchangeProvisioned(exchangeDir string) bool { return exchangeProvisioned(exchangeDir) }

func exchangeProvisioned(exchangeDir string) bool {
	if exchangeDir == "" {
		return false
	}
	parent := filepath.Dir(filepath.Clean(exchangeDir))
	info, err := os.Stat(parent)
	if err != nil {
		return false
	}
	return info.IsDir()
}

// ReaderHeartbeat derives reader availability from out/hb and nothing else.
//
// The vocabulary is closed: disabled (no directory configured), absent,
// unreadable, invalid, fresh, stale. A reader that stops rewriting the file must
// look stale even if its process is still alive.
func ReaderHeartbeat(exchangeDir string, clock func() float64) JournalReaderStatus {
	status := JournalReaderStatus{
		Status:                "disabled",
		StaleThresholdSeconds: JournalHBStaleSeconds,
	}
	if exchangeDir == "" {
		return status
	}
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	path := filepath.Join(exchangeDir, JournalHBName)
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			status.Status = "absent"
			return status
		}
		status.Status = "unreadable"
		return status
	}
	if !info.Mode().IsRegular() || info.Size() > JournalHBMaxBytes {
		status.Status = "invalid"
		return status
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		status.Status = "unreadable"
		return status
	}
	obj, ok := journal.DecodeJSONObject(string(raw))
	if !ok {
		status.Status = "invalid"
		return status
	}
	seq, seqOK := asInt(obj["seq"])
	ts, tsOK := asFloat(obj["ts"])
	if !seqOK || seq < 0 || !tsOK {
		status.Status = "invalid"
		return status
	}
	age := clock() - ts
	status.Seq = &seq
	status.AgeSeconds = &age
	if age > JournalHBStaleSeconds {
		status.Status = "stale"
	} else {
		status.Status = "fresh"
	}
	return status
}

// asInt and asFloat read a decoded JSON number without a float round-trip.
func asInt(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := number.Int64()
	if err != nil {
		return 0, false
	}
	return n, true
}

func asFloat(value any) (float64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := number.Float64()
	if err != nil {
		return 0, false
	}
	return f, true
}

func integer(value any) (int64, bool) { return asInt(value) }

func integerOr(value any, fallback int64) int64 {
	if n, ok := asInt(value); ok {
		return n
	}
	return fallback
}

func numeric(value any) (float64, bool) { return asFloat(value) }

func text(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	return ""
}
