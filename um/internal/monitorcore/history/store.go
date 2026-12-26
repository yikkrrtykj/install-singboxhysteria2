package history

// The store: one SQLite connection, one lock, one bounded timeline.
//
// Everything here is fail-soft in the same way the oracle is. A storage problem
// never raises into the publisher and never stops the collector; it flips a
// sanitized health code that the dashboard reports. The codes are a closed
// vocabulary on purpose -- the only error detail that ever leaves this package is
// a category, never exception text, never a path, never a row.

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	// Registers the pure-Go "sqlite" driver; no cgo, so the monitor still builds
	// as a single static binary on every platform in the support matrix.
	_ "modernc.org/sqlite"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// Sanitized failure codes. This is the complete vocabulary.
const (
	CodeDirUnsafe         = "history_dir_unsafe"
	CodeDBUnsafe          = "history_db_unsafe"
	CodeOpenFailed        = "history_open_failed"
	CodeSchemaUnsupported = "history_schema_unsupported"
	CodeWriteFailed       = "history_write_failed"
	CodeRetentionFailed   = "history_retention_failed"
	CodeReadFailed        = "history_read_failed"
	// CodeIngestApplyFailed is the settlement transaction's refusal. Nothing
	// settled and higher sequences do not leapfrog the blocked one.
	CodeIngestApplyFailed = "history_ingest_apply_failed"
	// CodeExchangeUnreadable is the B7-B distinction: the journal exchange
	// directory could not be enumerated AT ALL. It is NOT an empty directory --
	// "I could not look" is a storage failure, "I looked and found nothing" is a
	// clean pass, and collapsing them freezes ingest while looking healthy.
	CodeExchangeUnreadable = "history_journal_exchange_unreadable"
)

// Column allow-lists. A projection is a fixed list of columns, never "SELECT *":
// adding a column to a table must not silently widen what a reader can see.
var (
	SampleColumns = []string{
		"epoch", "iso_utc", "run_id",
		"monitor_uptime_seconds", "snapshot_version", "snapshot_generated_at",
		"last_success_at", "collector_stale", "api_status",
		"total_active_connections", "reality_active_connections",
		"hysteria2_active_connections", "other_active_connections",
		"uplink_rate", "downlink_rate",
		"skipped_events", "duplicate_events", "identity_conflicts",
		"abandoned_on_reset",
	}
	DeviceStateColumns = []string{
		"epoch", "iso_utc", "run_id", "device", "inbound",
		"active_connections", "device_status",
		"uplink_rate", "downlink_rate", "uplink_total", "downlink_total",
		"reason",
	}
	ProbeColumns = []string{
		"epoch", "iso_utc", "run_id", "cycle_id", "result_version",
		"dns_status", "dns_latency_ms", "dns_error_code",
		"https_status", "https_latency_ms", "https_error_code",
		"udp_status", "udp_latency_ms", "udp_error_code",
		"egress_status", "egress_latency_ms", "egress_error_code", "egress_ip",
		"egress_change",
	}
)

// isoSeconds renders unix seconds the way the oracle does. It delegates to the
// tracker's formatter rather than reimplementing it: this timestamp is written
// into the same columns the Python monitor writes, and a second copy of a tricky
// formatter is how two runtimes start disagreeing.
func isoSeconds(ts float64) string { return tracker.ISO(ts) }

// Health is the storage health projection.
type Health struct {
	Enabled       bool
	Degraded      bool
	LastSuccessAt string
	FailureCount  int64
	LastErrorCode string
	RunID         string
}

// Options configures a Store. The zero value is usable except for Dir.
type Options struct {
	Dir              string
	RunID            string
	MonitorVersion   string
	Clock            func() float64
	RetentionSeconds float64
	TargetBytes      int64
	CeilingBytes     int64
	CleanupInterval  float64
	// JournalExchangeDir, when set, makes the publication path drain the reader
	// exchange directory on its own cadence. Empty disables ingest exactly as an
	// absent directory does in the oracle.
	JournalExchangeDir string
}

// Store is the bounded history database.
type Store struct {
	opts  Options
	clock func() float64

	mu sync.Mutex
	db *sql.DB

	enabled       bool
	degraded      bool
	lastErrorCode string
	failureCount  int64
	lastSuccessTS float64
	lastCleanupTS float64

	// Publication-path state (see publish.go). It lives on the store rather than
	// in the caller because the throttles and the change detector must survive
	// across calls: a fresh detector per publish would re-write every row every
	// tick, and a fresh throttle would write a sample per publish instead of per
	// interval.
	sampleInterval    float64
	heartbeatInterval float64
	cleanupInterval   float64
	lastSampleAt      float64
	lastCleanupAt     float64
	deviceState       map[DeviceKey]deviceState

	// Journal ingest cadence, owned by the publication gate (see
	// publish.go). It lives here for the same reason the throttles above
	// do: a fresh value per publish would run a directory scan per tick.
	journalIngestInterval float64
	lastJournalIngestAt   float64

	// Journal-plane state (see journal.go). SEPARATE from the ordinary write
	// path for a load-bearing reason: a journal failure is reported through
	// Health() but a successful ordinary sample write must never clear it (and
	// vice versa). Health() composes the two. Recovery is a later ingest pass
	// that completes with nothing blocked -- and only that.
	journal journalPlane

	// Probe-plane state (see probe.go). It is deliberately separate from the
	// fields above: the probe plane degrades independently of the publication
	// path, so a diagnostics table that stopped accepting rows must not make the
	// timeline look broken (or vice versa).
	probe probePlane

	// Incident-plane state (see incident_write.go), separate from both of the
	// above for the same reason: an incident window that could not be persisted
	// is an incident decision the scanner must know about, but it is not a
	// timeline fault and it is not a probe fault. Folding them together would let
	// a full disk present as "the classifier is broken".
	incident incidentPlane
}

// Open validates storage and creates or migrates the schema.
//
// A refusal returns a non-nil Store whose Health() carries the sanitized code;
// the error is for callers that want to log a decision, not a reason to crash.
func Open(opts Options) (*Store, error) {
	if opts.Clock == nil {
		opts.Clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	if opts.RetentionSeconds <= 0 {
		opts.RetentionSeconds = schema.Retention.Seconds
	}
	if opts.TargetBytes <= 0 {
		opts.TargetBytes = schema.Retention.TargetBytes
	}
	if opts.CeilingBytes <= 0 {
		opts.CeilingBytes = schema.Retention.CeilingBytes
	}
	if opts.CleanupInterval <= 0 {
		opts.CleanupInterval = schema.Retention.CleanupIntervalSeconds
	}
	s := &Store{opts: opts, clock: opts.Clock, degraded: true}
	// The publication-path state is initialised here, not lazily: a nil map on
	// the first OnPublish would panic inside the publisher goroutine, and the
	// containment there would turn a programming error into "history silently
	// degraded forever".
	s.sampleInterval = SampleIntervalSeconds
	s.heartbeatInterval = DeviceHeartbeatSeconds
	s.cleanupInterval = opts.CleanupInterval
	s.deviceState = map[DeviceKey]deviceState{}
	s.journalIngestInterval = JournalIngestIntervalSeconds
	if err := s.openLocked(); err != nil {
		return s, err
	}
	return s, nil
}

func (s *Store) dbPath() string { return filepath.Join(s.opts.Dir, DBName) }

func (s *Store) openLocked() error {
	if err := s.validateDir(); err != nil {
		s.recordFailure(CodeDirUnsafe)
		return err
	}
	if err := s.validateDBFile(); err != nil {
		s.recordFailure(CodeDBUnsafe)
		return err
	}

	// Decide BEFORE connecting whether the file already carries bytes: a
	// non-empty SQLite file with no schema metadata is an unrelated (or
	// stripped) database and must never be claimed as fresh.
	preExisting := false
	if info, err := os.Stat(s.dbPath()); err == nil {
		preExisting = info.Size() > 0
	}

	db, err := sql.Open("sqlite", "file:"+s.dbPath())
	if err != nil {
		s.recordFailure(CodeOpenFailed)
		return err
	}
	// One connection, like the oracle: PRAGMAs then apply to the connection that
	// actually serves every statement, and there is no pool to diverge.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	if err := applyPragmas(db); err != nil {
		db.Close()
		s.recordFailure(CodeOpenFailed)
		return err
	}
	if err := s.enforceSchema(db, preExisting); err != nil {
		db.Close()
		s.recordFailure(CodeSchemaUnsupported)
		return err
	}

	s.db = db
	s.enabled = true
	if runtime.GOOS != "windows" {
		_ = os.Chmod(s.dbPath(), 0o600)
	}
	s.lastSuccessTS = s.clock()
	s.degraded = false
	s.lastErrorCode = ""

	// Startup cleanup runs BEFORE any new row is added, so a restart cannot
	// publish a sample into a database that is already over its ceiling.
	s.cleanupLocked()
	s.lastCleanupTS = s.clock()
	return nil
}

func applyPragmas(db *sql.DB) error {
	if _, err := db.Exec(fmt.Sprintf("PRAGMA busy_timeout=%d", schema.BusyTimeoutMS)); err != nil {
		return err
	}
	// journal_mode returns a row; it must be read, not just executed.
	var mode string
	if err := db.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode); err != nil {
		return err
	}
	if _, err := db.Exec("PRAGMA synchronous=FULL"); err != nil {
		return err
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		return err
	}
	// Only WRITE the header when the mode actually differs: re-setting an
	// unchanged auto_vacuum still bumps the change counter, and an accepted
	// re-open of an exact v1 database must mutate zero bytes.
	var autoVacuum int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&autoVacuum); err != nil {
		return err
	}
	if autoVacuum != 2 {
		if _, err := db.Exec("PRAGMA auto_vacuum=INCREMENTAL"); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) validateDir() error {
	path := s.opts.Dir
	if path == "" {
		return errors.New("history: no diagnostics directory")
	}
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			// A symlinked diagnostics directory could be repointed at another
			// filesystem between validation and write.
			return errors.New("history: diagnostics directory is a symlink")
		}
		if !info.IsDir() {
			return errors.New("history: diagnostics path is not a directory")
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
	} else {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}
	info, err = os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o700 {
		return errors.New("history: diagnostics directory mode is not 0700")
	}
	return nil
}

func (s *Store) validateDBFile() error {
	info, err := os.Lstat(s.dbPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("history: database is a symlink")
	}
	if !info.Mode().IsRegular() {
		return errors.New("history: database is not a regular file")
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := os.Chmod(s.dbPath(), 0o600); err != nil {
		return err
	}
	info, err = os.Stat(s.dbPath())
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o600 {
		return errors.New("history: database mode is not 0600")
	}
	return nil
}

// enforceSchema is the strict schema gate.
//
// Six shapes are accepted and nothing else: a genuinely fresh database, an exact
// current-version database, and an exact v1/v2/v3/v4 database that is migrated
// forward in ONE transaction. A newer, zero, negative, malformed or meta-less
// claim, a stripped or hybrid shape, or any unrelated extra table is refused
// before a single byte is mutated.
func (s *Store) enforceSchema(db *sql.DB, preExisting bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	// Roll back on EVERY exit that is not a commit. Testing a captured `err`
	// here would miss every early `return errors.New(...)`, leaving an open
	// transaction (and its lock) behind on exactly the paths that are supposed
	// to leave the file untouched.
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	tables, err := tableSet(tx)
	if err != nil {
		return err
	}
	if len(tables) == 0 {
		if preExisting {
			return errors.New("history: a non-empty database carries no schema metadata")
		}
		if err = createFresh(tx, isoSeconds(s.clock()), s.opts.MonitorVersion); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		committed = true
		return nil
	}

	var raw string
	row := tx.QueryRow("SELECT value FROM meta WHERE key='schema_version'")
	if err = row.Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("history: no schema_version row")
		}
		return err
	}
	if !declaredVersionRe.MatchString(raw) {
		return errors.New("history: malformed schema_version claim")
	}
	var version int
	if _, scanErr := fmt.Sscanf(raw, "%d", &version); scanErr != nil {
		return errors.New("history: malformed schema_version claim")
	}

	if version == SchemaVersion {
		if !shapeMatches(tables, version) {
			return fmt.Errorf("history: v%d shape mismatch (found %v)", version, sortedNames(tables))
		}
		// A missing continuity row under a complete table set is an unknown
		// shape too -- never something to repair.
		if err = requireRow(tx, "SELECT terminal_seq FROM journal_ingest_state WHERE id = 1"); err != nil {
			return err
		}
		if err = requireRow(tx, "SELECT id FROM incident_runtime_state WHERE id = 1"); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		committed = true
		return nil
	}
	if version < 1 || version >= SchemaVersion {
		// NEWER, ZERO or NEGATIVE: refuse. An explicit forward-only migration is
		// the only way a future release may adopt it.
		return fmt.Errorf("history: unsupported declared version %d", version)
	}
	if !shapeMatches(tables, version) {
		return fmt.Errorf("history: v%d shape mismatch (found %v)", version, sortedNames(tables))
	}
	if err = migrate(tx, version, isoSeconds(s.clock())); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

func requireRow(tx *sql.Tx, query string) error {
	var ignored any
	if err := tx.QueryRow(query).Scan(&ignored); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("history: continuity row is missing")
		}
		return err
	}
	return nil
}

func tableSet(tx *sql.Tx) (map[string]struct{}, error) {
	rows, err := tx.Query("SELECT name FROM sqlite_master WHERE type='table'")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[name] = struct{}{}
	}
	return out, rows.Err()
}

// Close releases the connection.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		_ = s.db.Close()
		s.db = nil
	}
	s.enabled = false
}

// Health reports storage health. It never raises.
func (s *Store) Health() Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Health{
		// Composed surface: the ordinary write path, the journal ingest path and
		// the probe ingest path carry INDEPENDENT degraded states; any one of them
		// makes the whole history degraded. The code precedence is
		// write > journal > probe (the primary data path wins), but a lower-plane
		// code is NEVER swallowed by a successful higher-plane write in the same
		// publication.
		//
		// The incident plane is deliberately NOT part of this composition: it is
		// the classifier's own persistence, so feeding its degradation back into
		// the evidence would let one refused close poison the next classification's
		// health judgement. It is reported through IncidentStatus instead.
		Enabled:       s.enabled,
		Degraded:      s.degraded || s.journal.degraded || s.probe.degraded,
		FailureCount:  s.failureCount,
		LastErrorCode: s.composedErrorCodeLocked(),
		RunID:         s.opts.RunID,
	}
	if s.lastSuccessTS != 0 {
		out.LastSuccessAt = isoSeconds(s.lastSuccessTS)
	}
	return out
}

// composedErrorCodeLocked applies the documented precedence.
func (s *Store) composedErrorCodeLocked() string {
	if s.lastErrorCode != "" {
		return s.lastErrorCode
	}
	if s.journal.degraded {
		return s.journal.lastErrorCode
	}
	if s.probe.degraded {
		return s.probe.lastErrorCode
	}
	if s.degraded {
		// A degraded flag with no code cannot happen through the writers in this
		// package, but a reader that reported "degraded, no reason" would be worse
		// than naming the read it could not perform.
		return CodeReadFailed
	}
	return ""
}

// evidenceHealthLocked is the composed health of the three planes the CLASSIFIER
// reads (ordinary samples / journal / probe).
//
// It is shared by Health() and by the bundle reader so the two surfaces cannot
// drift: a classifier that judged evidence health from a different rule than the
// operator's health page would be answering a different question with the same
// name.
func (s *Store) evidenceHealthLocked() (bool, string) {
	degraded := s.degraded || s.journal.degraded || s.probe.degraded
	return degraded, s.composedErrorCodeLocked()
}

func (s *Store) recordFailure(code string) {
	s.failureCount++
	s.degraded = true
	s.lastErrorCode = code
}

// Cleanup runs retention now. The publication path calls it on its own cadence.
func (s *Store) Cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked()
}

// cleanupLocked applies time-based retention, then the size cap.
func (s *Store) cleanupLocked() {
	if s.db == nil {
		return
	}
	horizon := s.clock() - s.opts.RetentionSeconds
	stmts := []struct {
		sql string
		arg float64
	}{
		{"DELETE FROM timeline_samples WHERE epoch < ?", horizon},
		{"DELETE FROM device_protocol_states WHERE epoch < ?", horizon},
		{"DELETE FROM network_probe_samples WHERE epoch < ?", horizon},
		// Journal runs age out by their ingest epoch; their events ride the FK
		// cascade. journal_ingest_state is the terminal continuity authority: one
		// bounded row, never pruned.
		{"DELETE FROM journal_runs WHERE ingested_epoch < ?", horizon},
		{"DELETE FROM journal_ingest_audit WHERE epoch < ?", horizon},
		// A CLOSED incident window ages out by its last signal; an OPEN window is
		// live operational state and is never pruned. incident_runtime_state is
		// continuity and never prunes at all.
		{"DELETE FROM incident_windows WHERE state = 'closed' AND last_signal_epoch < ?", horizon},
		{"DELETE FROM operator_markers WHERE epoch < ?", horizon},
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt.sql, stmt.arg); err != nil {
			s.recordFailure(CodeRetentionFailed)
			return
		}
	}
	// Time-based retention is the normal path. Size pruning kicks in only when
	// the HARD CEILING is crossed, and then forgets the OLDEST rows until back
	// below the soft TARGET: newest rows are never sacrificed for old.
	if size, err := s.dbBytes(); err == nil && size > s.opts.CeilingBytes {
		if err := s.pruneToTarget(); err != nil {
			s.recordFailure(CodeRetentionFailed)
			return
		}
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(s.dbPath(), 0o600)
	}
}

func (s *Store) dbBytes() (int64, error) {
	var pages, pageSize int64
	if err := s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		return 0, err
	}
	if err := s.db.QueryRow("PRAGMA page_size").Scan(&pageSize); err != nil {
		return 0, err
	}
	return pages * pageSize, nil
}

// pruneToTarget deletes globally OLDEST rows across ALL pruned tables as ONE
// timeline.
//
// Contract: no row at time T2 may be deleted while a strictly older row at T1
// still exists in ANY pruned table; the survivors are always a newest-suffix of
// the merged epoch order. Ties at the cut epoch are settled deterministically
// (source order, then rowid). journal_runs cascade their events;
// journal_ingest_state is continuity, not history.
//
// File size can only be re-measured after a full VACUUM: incremental vacuum
// releases free pages at the END of the file, but oldest-first deletes free pages
// behind live newest rows, so without the rewrite the measured size never drops
// and the loop would drain the whole table.
func (s *Store) pruneToTarget() error {
	sources := schema.Retention.PruneSources
	for attempt := 0; attempt < 64; attempt++ {
		size, err := s.dbBytes()
		if err != nil {
			return err
		}
		if size <= s.opts.TargetBytes {
			return nil
		}
		var total int64
		counts := make([]int64, len(sources))
		for i, source := range sources {
			if err := s.db.QueryRow("SELECT COUNT(*) FROM " + source[0]).Scan(&counts[i]); err != nil {
				return err
			}
			total += counts[i]
		}
		if total <= 0 {
			return nil
		}
		fraction := float64(size-s.opts.TargetBytes) / float64(size)
		if fraction < 0.10 {
			fraction = 0.10
		}
		k := int64(float64(total)*fraction) + 1
		if k < int64(schema.Retention.PruneBatchRows) {
			k = int64(schema.Retention.PruneBatchRows)
		}
		if k > total {
			k = total
		}

		union := ""
		for i, source := range sources {
			if i > 0 {
				union += " UNION ALL"
			}
			union += fmt.Sprintf(" SELECT %s AS epoch FROM %s", source[1], source[0])
		}
		var cut float64
		if err := s.db.QueryRow(
			"SELECT epoch FROM ("+union+") ORDER BY epoch ASC LIMIT 1 OFFSET ?",
			k-1).Scan(&cut); err != nil {
			return err
		}

		remaining := k
		for _, source := range sources { // strictly older than the cut
			if remaining <= 0 {
				break
			}
			result, err := s.db.Exec(
				fmt.Sprintf("DELETE FROM %s WHERE %s < ?", source[0], source[1]), cut)
			if err != nil {
				return err
			}
			if affected, err := result.RowsAffected(); err == nil && affected > 0 {
				remaining -= affected
			}
		}
		for _, source := range sources { // top up AT the cut epoch
			if remaining <= 0 {
				break
			}
			result, err := s.db.Exec(fmt.Sprintf(
				"DELETE FROM %s WHERE rowid IN (SELECT rowid FROM %s"+
					" WHERE %s = ? ORDER BY rowid ASC LIMIT ?)",
				source[0], source[0], source[1]), cut, remaining)
			if err != nil {
				return err
			}
			if affected, err := result.RowsAffected(); err == nil && affected > 0 {
				remaining -= affected
			}
		}
		// VACUUM cannot run inside a transaction, and it is the only way the
		// measured size can actually drop.
		if _, err := s.db.Exec("VACUUM"); err != nil {
			return err
		}
	}
	return nil
}

// RetentionSeconds reports the store's own retention horizon.
//
// The marker route validates an explicit epoch against the same window the store
// enforces, so a request refused here cannot have been accepted by a second opinion.
func (s *Store) RetentionSeconds() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.RetentionSeconds
}

// QueryLimitDefault and QueryLimitMax are the wire bounds of every bounded read.
//
// They are exported because the HTTP layer must validate and CAP the same numbers the
// store clamps to: two spellings of the ceiling would let the response report a limit
// the query did not use.
const (
	QueryLimitDefault = 500
	QueryLimitMax     = 2000
)

// Timeline is one bounded read of the persisted history.
type Timeline struct {
	Samples      []map[string]any
	DeviceStates []map[string]any
	ProbeRows    []map[string]any
	Truncated    bool
	Limit        int
}

// QueryTimeline reads the bounded timeline.
//
// One bounded read surface, three projections, no arbitrary filters. A read
// failure returns empty lists and records a code -- reads never raise.
func (s *Store) QueryTimeline(since *float64, limit int) Timeline {
	if limit <= 0 {
		limit = QueryLimitDefault
	}
	if limit > QueryLimitMax {
		limit = QueryLimitMax
	}
	out := Timeline{Limit: limit}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		return out
	}
	samples, truncatedS, err := s.queryTable("timeline_samples", SampleColumns, since, limit)
	if err != nil {
		s.recordFailure(CodeReadFailed)
		return Timeline{Limit: limit}
	}
	states, truncatedD, err := s.queryTable("device_protocol_states", DeviceStateColumns, since, limit)
	if err != nil {
		s.recordFailure(CodeReadFailed)
		return Timeline{Limit: limit}
	}
	probes, truncatedP, err := s.queryTable("network_probe_samples", ProbeColumns, since, limit)
	if err != nil {
		s.recordFailure(CodeReadFailed)
		return Timeline{Limit: limit}
	}
	out.Samples = samples
	out.DeviceStates = states
	out.ProbeRows = probes
	out.Truncated = truncatedS || truncatedD || truncatedP
	return out
}

func (s *Store) queryTable(table string, columns []string, since *float64, limit int) ([]map[string]any, bool, error) {
	selectSQL := "SELECT " + joinComma(columns) + " FROM " + table
	var rows *sql.Rows
	var err error
	if since == nil {
		rows, err = s.db.Query(selectSQL+" ORDER BY epoch DESC LIMIT ?", limit+1)
	} else {
		rows, err = s.db.Query(selectSQL+" WHERE epoch >= ? ORDER BY epoch DESC LIMIT ?", *since, limit+1)
	}
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	names, err := rows.Columns()
	if err != nil {
		return nil, false, err
	}
	var collected []map[string]any
	for rows.Next() {
		values := make([]any, len(names))
		targets := make([]any, len(names))
		for i := range values {
			targets[i] = &values[i]
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, false, err
		}
		row := make(map[string]any, len(names))
		for i, name := range names {
			row[name] = normalizeValue(values[i])
		}
		collected = append(collected, row)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(collected) > limit
	if truncated {
		collected = collected[:limit]
	}
	reverse(collected)
	return collected, truncated, nil
}

// normalizeValue converts driver types into the shapes a JSON projection expects,
// without losing the distinction between an integer and a real.
func normalizeValue(v any) any {
	switch value := v.(type) {
	case []byte:
		return string(value)
	default:
		return value
	}
}

func reverse(rows []map[string]any) {
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
}

func joinComma(items []string) string {
	out := ""
	for i, item := range items {
		if i > 0 {
			out += ", "
		}
		out += item
	}
	return out
}
