// Package store is the Go port of monitor-v2/web/remote_store.py: the
// independent, disposable three-table Remote Probes v1 SQLite plane.
//
// Invariants carried over verbatim from the Python oracle:
//
//   - evidence (samples) is disposable, receipts are immutable authority;
//   - high-water marks never prove receipt existence (a run's max_seq row and
//     every lower receipt must exist, and every sample body must still be the
//     canonical encoding of its own content and hash);
//   - an unknown/malformed schema is refused WITHOUT modifying the file;
//   - retention and storage bounds are explicit, bounded and independent
//     (sample bytes, receipt rows, run rows, database page bytes, working
//     space).
//
// Errors never carry exception text, paths or rows. A caller only ever sees a
// closed code.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	// Registers the pure-Go "sqlite" driver (same driver the oracle-compatible
	// history store uses).
	sqlite "modernc.org/sqlite"
	sqlitelib "modernc.org/sqlite/lib"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/wire"
)

// Frozen Remote Probes v1 storage contract.
const (
	DBDirName         = "remote-probes"
	DBName            = "remote-probes.sqlite3"
	SchemaUserVersion = 1
	BusyTimeoutMS     = 5000

	TableSamples  = "remote_probe_samples"
	TableRuns     = "remote_probe_runs"
	TableReceipts = "remote_probe_receipts"

	MaxAgeSeconds   = 7 * 86400.0
	NewSampleMaxAge = MaxAgeSeconds + 12*3600

	SoftBudgetBytes = 16 * 1024 * 1024
	HardBudgetBytes = 24 * 1024 * 1024

	SampleRowCharge  int64 = 256
	ReceiptRowCharge int64 = 256
	RunRowCharge     int64 = 1024

	MaxRunsPerProbe     int64 = 64
	MaxRunsGlobal       int64 = 4096
	MaxReceiptsPerProbe int64 = 131072
	MaxReceiptsGlobal   int64 = 1048576

	ReceiptBudgetBytes int64 = 256 * 1024 * 1024
	RunBudgetBytes     int64 = 4 * 1024 * 1024
	DBBudgetBytes      int64 = 320 * 1024 * 1024
	WorkingBudgetBytes int64 = 1024 * 1024 * 1024

	RunLifetimeSeconds = 30 * 86400.0
	PruneBatch         = 256
	ReadLimit          = 256

	// SampleEpochFutureSlack is the store-side future bound (now + 300).
	SampleEpochFutureSlack = 300.0
)

// StatusKeys is the complete closed status projection vocabulary.
var StatusKeys = []string{
	"budget_pruned", "budget_pruned_total", "retained_since_epoch",
	"sample_count", "sample_bytes", "receipt_count", "receipt_bytes",
	"run_count", "run_bytes", "db_live_bytes", "db_allocated_bytes",
	"capacity_code",
}

// Closed sanitized codes. The same tokens the ingest plane re-exports.
const (
	CodeUnavailable     = "remote_store_unavailable"
	CodeRunCapacity     = "remote_run_capacity"
	CodeReceiptCapacity = "remote_receipt_capacity"
	CodeStorageCapacity = "remote_storage_capacity"
)

// Error is a sanitized remote-only failure carrying one closed code.
type Error struct {
	Code string
}

func (e *Error) Error() string { return e.Code }

// ErrInvalidReadBounds is the bounded-read refusal (oracle: ValueError).
var ErrInvalidReadBounds = errors.New("invalid remote read bounds")

var errUnavailable = &Error{Code: CodeUnavailable}

// CodeOf returns the closed code of a store failure, or CodeUnavailable for a
// sanitized/foreign error. ok is false when err is nil.
func CodeOf(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	var storeErr *Error
	if errors.As(err, &storeErr) {
		return storeErr.Code, true
	}
	return CodeUnavailable, true
}

// SCHEMA is both the v1 DDL and the constraint gate: names alone establish no
// authority, so the normalized SQL text must match exactly.
var schema = []string{
	"CREATE TABLE remote_probe_runs (probe_id TEXT NOT NULL, run TEXT NOT NULL, " +
		"max_seq INTEGER NOT NULL CHECK(max_seq >= 1), " +
		"max_sample_epoch REAL NOT NULL CHECK(max_sample_epoch >= 0), " +
		"created_epoch REAL NOT NULL, last_activity_epoch REAL NOT NULL, " +
		"PRIMARY KEY(probe_id, run))",
	"CREATE TABLE remote_probe_receipts (probe_id TEXT NOT NULL, run TEXT NOT NULL, " +
		"seq INTEGER NOT NULL CHECK(seq >= 1), body_hash BLOB NOT NULL " +
		"CHECK(typeof(body_hash) = 'blob' AND length(body_hash) = 32), " +
		"accepted_epoch REAL NOT NULL, PRIMARY KEY(probe_id, run, seq), " +
		"FOREIGN KEY(probe_id, run) REFERENCES remote_probe_runs(probe_id, run) ON DELETE CASCADE)",
	"CREATE TABLE remote_probe_samples (probe_id TEXT NOT NULL, run TEXT NOT NULL, " +
		"seq INTEGER NOT NULL, sample_epoch REAL NOT NULL CHECK(sample_epoch >= 0), " +
		"received_epoch REAL NOT NULL, body_hash BLOB NOT NULL " +
		"CHECK(typeof(body_hash) = 'blob' AND length(body_hash) = 32), body BLOB NOT NULL " +
		"CHECK(typeof(body) = 'blob' AND length(body) BETWEEN 1 AND 16384), " +
		"PRIMARY KEY(probe_id, run, seq), FOREIGN KEY(probe_id, run, seq) " +
		"REFERENCES remote_probe_receipts(probe_id, run, seq) ON DELETE CASCADE)",
	"CREATE INDEX remote_probe_samples_age ON remote_probe_samples(sample_epoch, probe_id, run, seq)",
	"CREATE INDEX remote_probe_runs_activity ON remote_probe_runs(last_activity_epoch)",
}

// Verdicts returned by Accept.
const (
	VerdictAccepted                 = "accepted"
	VerdictDuplicate                = "duplicate"
	VerdictEquivocation             = "equivocation"
	VerdictSampleEpochOutOfRange    = "sample_epoch_out_of_range"
	VerdictSequenceNotIncreasing    = "sequence_not_increasing"
	VerdictSampleEpochNotIncreasing = "sample_epoch_not_increasing"
)

// RunState is one run's durable high-water projection.
type RunState struct {
	MaxSeq            int64
	MaxSampleEpoch    float64
	CreatedEpoch      float64
	LastActivityEpoch float64
}

// Status is the closed store status snapshot. The JSON tags are the oracle's
// status projection keys.
type Status struct {
	BudgetPruned      bool  `json:"budget_pruned"`
	BudgetPrunedTotal int64 `json:"budget_pruned_total"`
	// RetainedSinceEpoch is nil when no sample is retained right now.
	RetainedSinceEpoch *float64 `json:"retained_since_epoch"`
	SampleCount        int64    `json:"sample_count"`
	SampleBytes        int64    `json:"sample_bytes"`
	ReceiptCount       int64    `json:"receipt_count"`
	ReceiptBytes       int64    `json:"receipt_bytes"`
	RunCount           int64    `json:"run_count"`
	RunBytes           int64    `json:"run_bytes"`
	DBLiveBytes        int64    `json:"db_live_bytes"`
	DBAllocatedBytes   int64    `json:"db_allocated_bytes"`
	// CapacityCode is nil when the store is within all three budgets (the
	// oracle projects None); otherwise it is one closed code.
	CapacityCode *string `json:"capacity_code"`
}

// Store is the bounded Remote Probes v1 database.
//
// The bounds are exported fields, like the oracle's injectable attributes:
// deterministic tests shrink them; production leaves the frozen constants.
type Store struct {
	directory string
	dbPath    string
	clock     func() float64

	mu     sync.Mutex
	db     *sql.DB
	opened bool

	HardBudget          int64
	SoftBudget          int64
	PruneBatch          int64
	MaxRunsPerProbe     int64
	MaxRunsGlobal       int64
	MaxReceiptsPerProbe int64
	MaxReceiptsGlobal   int64
	ReceiptBudget       int64
	RunBudget           int64
	DBBudget            int64
	WorkingBudget       int64

	budgetPruned      bool
	budgetPrunedTotal int64
}

// DefaultClock is the wall clock the oracle uses.
func DefaultClock() float64 { return float64(unixNow()) }

// New builds an unopened store rooted at dataDir (the oracle's data_dir).
func New(dataDir string, clock func() float64) *Store {
	if clock == nil {
		clock = DefaultClock
	}
	directory := filepath.Join(dataDir, DBDirName)
	return &Store{
		directory:           directory,
		dbPath:              filepath.Join(directory, DBName),
		clock:               clock,
		HardBudget:          HardBudgetBytes,
		SoftBudget:          SoftBudgetBytes,
		PruneBatch:          PruneBatch,
		MaxRunsPerProbe:     MaxRunsPerProbe,
		MaxRunsGlobal:       MaxRunsGlobal,
		MaxReceiptsPerProbe: MaxReceiptsPerProbe,
		MaxReceiptsGlobal:   MaxReceiptsGlobal,
		ReceiptBudget:       ReceiptBudgetBytes,
		RunBudget:           RunBudgetBytes,
		DBBudget:            DBBudgetBytes,
		WorkingBudget:       WorkingBudgetBytes,
	}
}

// Directory is the physically independent store directory.
func (s *Store) Directory() string { return s.directory }

// DBPath is the physically independent database path.
func (s *Store) DBPath() string { return s.dbPath }

// Clock returns the store clock.
func (s *Store) Clock() float64 { return s.clock() }

// Open validates storage, creates or verifies the v1 schema and applies startup
// retention. Any refusal is a single sanitized CodeUnavailable error and the
// file is left byte-for-byte untouched (the schema gate runs before any
// journal-mode or retention write).
func (s *Store) Open() (*Store, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.openLocked(); err != nil {
		s.closeLocked()
		return nil, errUnavailable
	}
	return s, nil
}

func (s *Store) openLocked() error {
	if err := s.ensurePaths(); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", "file:"+s.dbPath)
	if err != nil {
		return err
	}
	// One connection: PRAGMAs then apply to the connection that serves every
	// statement, exactly like the oracle's single sqlite3 handle.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	s.db = db
	if _, err := db.Exec(fmt.Sprintf("PRAGMA busy_timeout=%d", BusyTimeoutMS)); err != nil {
		return err
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		return err
	}
	// Gate BEFORE journal/retention writes: an incompatible draft stays intact.
	if err := s.verifySchemaLocked(); err != nil {
		return err
	}
	var mode string
	if err := db.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode); err != nil {
		return err
	}
	if !strings.EqualFold(mode, "delete") {
		return fmt.Errorf("store: journal mode %q", mode)
	}
	if _, err := db.Exec("PRAGMA synchronous=FULL"); err != nil {
		return err
	}
	if err := s.setPageCeilingLocked(); err != nil {
		return err
	}
	s.opened = true
	if err := s.enforceRetentionLocked(s.clock(), true); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(s.dbPath, 0o600)
	}
	return nil
}

// Close releases the database handle; it is idempotent.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *Store) closeLocked() {
	if s.db != nil {
		_ = s.db.Close()
	}
	s.db = nil
	s.opened = false
}

func (s *Store) ensurePaths() error {
	if info, err := os.Lstat(s.directory); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("store: unsafe directory")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(s.directory, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.directory, 0o700); err != nil && runtime.GOOS != "windows" {
		return err
	}
	dirInfo, err := os.Lstat(s.directory)
	if err != nil {
		return err
	}
	if !dirInfo.IsDir() {
		return errors.New("store: unsafe directory")
	}
	if runtime.GOOS != "windows" {
		if dirInfo.Mode().Perm() != 0o700 || !ownedByCurrentUser(dirInfo) {
			return errors.New("store: unsafe directory authority")
		}
	}
	if _, err := os.Lstat(s.dbPath); os.IsNotExist(err) {
		file, err := os.OpenFile(s.dbPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag(), 0o600)
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	before, err := os.Lstat(s.dbPath)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return errors.New("store: unsafe DB")
	}
	opened, err := os.OpenFile(s.dbPath, os.O_RDONLY|noFollowFlag(), 0)
	if err != nil {
		return err
	}
	openedInfo, err := opened.Stat()
	closeErr := opened.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if !os.SameFile(before, openedInfo) {
		return errors.New("store: unsafe DB object")
	}
	if runtime.GOOS != "windows" {
		if openedInfo.Mode().Perm() != 0o600 || !ownedByCurrentUser(openedInfo) {
			return errors.New("store: unsafe DB authority")
		}
	}
	return nil
}

func normalizeSQL(text string) string {
	return strings.Join(strings.Fields(strings.ToLower(text)), " ")
}

type schemaObject struct {
	kind string
	name string
	sql  string
}

func (s *Store) verifySchemaLocked() error {
	db := s.db
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	rows, err := db.Query("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
	if err != nil {
		return err
	}
	objects := make([]schemaObject, 0, len(schema))
	for rows.Next() {
		var object schemaObject
		var sqlText sql.NullString
		if err := rows.Scan(&object.kind, &object.name, &sqlText); err != nil {
			rows.Close()
			return err
		}
		object.sql = sqlText.String
		objects = append(objects, object)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	_ = rows.Close()
	if len(objects) == 0 && version == 0 {
		if _, err := db.Exec("BEGIN IMMEDIATE"); err != nil {
			return err
		}
		failed := false
		for _, statement := range schema {
			if _, err := db.Exec(statement); err != nil {
				failed = true
				break
			}
		}
		if failed {
			_, _ = db.Exec("ROLLBACK")
			return errors.New("store: schema creation failed")
		}
		if _, err := db.Exec("PRAGMA user_version=1"); err != nil {
			_, _ = db.Exec("ROLLBACK")
			return err
		}
		if _, err := db.Exec("COMMIT"); err != nil {
			return err
		}
	} else if version != SchemaUserVersion || len(objects) != len(schema) || !sameNormalizedSQL(objects) {
		return errors.New("store: incompatible schema")
	}
	var quickCheck string
	if err := db.QueryRow("PRAGMA quick_check").Scan(&quickCheck); err != nil {
		return err
	}
	if !strings.EqualFold(quickCheck, "ok") {
		return errors.New("store: inconsistent store")
	}
	fkRows, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	hasForeignKeyProblem := fkRows.Next()
	if err := fkRows.Err(); err != nil {
		fkRows.Close()
		return err
	}
	if err := fkRows.Close(); err != nil {
		return err
	}
	if hasForeignKeyProblem {
		return errors.New("store: inconsistent store")
	}
	if rowExists(db, "SELECT 1 FROM remote_probe_runs r LEFT JOIN remote_probe_receipts p "+
		"ON p.probe_id=r.probe_id AND p.run=r.run AND p.seq=r.max_seq "+
		"WHERE p.seq IS NULL OR EXISTS (SELECT 1 FROM remote_probe_receipts q "+
		"WHERE q.probe_id=r.probe_id AND q.run=r.run AND q.seq>r.max_seq) LIMIT 1") {
		return errors.New("store: inconsistent progression")
	}
	if rowExists(db, "SELECT 1 FROM remote_probe_samples s JOIN remote_probe_receipts p "+
		"USING(probe_id,run,seq) JOIN remote_probe_runs r USING(probe_id,run) "+
		"WHERE s.body_hash != p.body_hash OR s.sample_epoch>r.max_sample_epoch "+
		"OR (s.seq=r.max_seq AND s.sample_epoch != r.max_sample_epoch) LIMIT 1") {
		return errors.New("store: inconsistent evidence")
	}
	if err := s.validateRunRowsLocked(); err != nil {
		return err
	}
	if rowExists(db, "SELECT 1 FROM remote_probe_receipts p JOIN remote_probe_runs r "+
		"USING(probe_id,run) WHERE typeof(seq)!='integer' OR seq<1 "+
		"OR typeof(accepted_epoch) NOT IN ('integer','real') OR accepted_epoch<0 "+
		"OR accepted_epoch>r.last_activity_epoch LIMIT 1") {
		return errors.New("store: invalid receipt state")
	}
	return s.validateSampleRowsLocked()
}

func sameNormalizedSQL(objects []schemaObject) bool {
	expected := make(map[string]struct{}, len(schema))
	for _, statement := range schema {
		expected[normalizeSQL(statement)] = struct{}{}
	}
	for _, object := range objects {
		if _, ok := expected[normalizeSQL(object.sql)]; !ok {
			return false
		}
	}
	return true
}

func (s *Store) validateRunRowsLocked() error {
	rows, err := s.db.Query("SELECT probe_id,run,max_seq,max_sample_epoch,created_epoch,last_activity_epoch FROM remote_probe_runs")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var probeID, run string
		var seqValue, epochValue, createdValue, activityValue any
		if err := rows.Scan(&probeID, &run, &seqValue, &epochValue, &createdValue, &activityValue); err != nil {
			return err
		}
		seq, seqOK := seqValue.(int64)
		epoch, epochOK := sqlNumber(epochValue)
		created, createdOK := sqlNumber(createdValue)
		activity, activityOK := sqlNumber(activityValue)
		if !wire.ValidProbeID(probeID) || !wire.ValidRun(run) || !seqOK || !wire.ValidSeq(seq) ||
			!epochOK || !createdOK || !activityOK ||
			epoch < 0 || created < 0 || activity < 0 || activity < created {
			return errors.New("store: invalid run state")
		}
	}
	return rows.Err()
}

func (s *Store) validateSampleRowsLocked() error {
	rows, err := s.db.Query("SELECT probe_id,run,seq,sample_epoch,received_epoch,body_hash,body FROM remote_probe_samples")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var probeID, run string
		var seqValue, epochValue, receivedValue any
		var digest, body []byte
		if err := rows.Scan(&probeID, &run, &seqValue, &epochValue, &receivedValue, &digest, &body); err != nil {
			return err
		}
		sample, err := wire.DecodeSample(body)
		if err != nil {
			return errors.New("store: inconsistent evidence hash")
		}
		canonical, err := wire.CanonicalJSON(sample.Value())
		if err != nil || !bytesEqual(canonical, body) {
			return errors.New("store: inconsistent evidence hash")
		}
		if !bytesEqual(sha256Sum(body), digest) {
			return errors.New("store: inconsistent evidence hash")
		}
		seq, seqOK := seqValue.(int64)
		epoch, epochOK := sqlNumber(epochValue)
		_, receivedOK := sqlNumber(receivedValue)
		if !seqOK || !epochOK || !receivedOK || seq != sample.Seq ||
			epoch != sample.SampleEpoch || sample.ProbeID != probeID || sample.Run != run {
			return errors.New("store: inconsistent evidence hash")
		}
	}
	return rows.Err()
}

// sqlNumber accepts the int/float shapes SQLite can return for a REAL value.
func sqlNumber(value any) (float64, bool) {
	switch typed := value.(type) {
	case int64:
		return float64(typed), true
	case float64:
		return typed, true
	default:
		return 0, false
	}
}

func rowExists(db *sql.DB, query string) bool {
	var one int
	err := db.QueryRow(query).Scan(&one)
	return err == nil
}

func (s *Store) now(now *float64) float64 {
	if now != nil {
		return *now
	}
	return s.clock()
}

// -- transaction plumbing ----------------------------------------------------

// transactionLocked runs fn inside BEGIN IMMEDIATE/COMMIT. The caller holds
// s.mu and the store is open. SQLite "database or disk is full" becomes
// CodeStorageCapacity; any other driver failure becomes CodeUnavailable.
func (s *Store) transactionLocked(fn func() error) error {
	if !s.opened || s.db == nil {
		return errUnavailable
	}
	if _, err := s.db.Exec("BEGIN IMMEDIATE"); err != nil {
		return mapDriverError(err)
	}
	inTransaction := true
	defer func() {
		if inTransaction {
			_, _ = s.db.Exec("ROLLBACK")
		}
	}()
	if err := fn(); err != nil {
		return mapDriverError(err)
	}
	if _, err := s.db.Exec("COMMIT"); err != nil {
		if _, rollbackErr := s.db.Exec("ROLLBACK"); rollbackErr == nil {
			inTransaction = false
		}
		return mapDriverError(err)
	}
	inTransaction = false
	return nil
}

func mapDriverError(err error) error {
	if err == nil {
		return nil
	}
	var storeErr *Error
	if errors.As(err, &storeErr) {
		return err
	}
	if isSQLiteFull(err) {
		return &Error{Code: CodeStorageCapacity}
	}
	return errUnavailable
}

func isSQLiteFull(err error) bool {
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) && sqliteErr.Code() == sqlitelib.SQLITE_FULL {
		return true
	}
	return strings.Contains(err.Error(), "database or disk is full")
}

// -- retention and pruning ---------------------------------------------------

func (s *Store) notePrunedLocked(count int64) {
	if count > 0 {
		s.budgetPruned = true
		s.budgetPrunedTotal++
	}
}

// pruneLocked deletes runs past their lifetime (receipts cascade with them) and
// samples past the evidence age, then trims oldest samples while the hard
// sample budget is exceeded. Only legal run expiry cascades into receipts;
// sample pruning cannot.
func (s *Store) pruneLocked(now float64, prospectiveSampleBytes int64) (int64, error) {
	if _, err := s.db.Exec("DELETE FROM remote_probe_runs WHERE last_activity_epoch < ?", now-RunLifetimeSeconds); err != nil {
		return 0, err
	}
	if _, err := s.db.Exec("DELETE FROM remote_probe_samples WHERE sample_epoch < ?", now-MaxAgeSeconds); err != nil {
		return 0, err
	}
	var pruned int64
	sampleBytes, err := s.sampleBytesLocked()
	if err != nil {
		return pruned, err
	}
	if sampleBytes+prospectiveSampleBytes > s.HardBudget {
		for sampleBytes+prospectiveSampleBytes > s.SoftBudget {
			if s.PruneBatch < 1 {
				s.PruneBatch = 1
			}
			result, err := s.db.Exec("DELETE FROM remote_probe_samples WHERE rowid IN "+
				"(SELECT rowid FROM remote_probe_samples ORDER BY sample_epoch,probe_id,run,seq LIMIT ?)",
				s.PruneBatch)
			if err != nil {
				return pruned, err
			}
			removed, err := result.RowsAffected()
			if err != nil {
				return pruned, err
			}
			if removed <= 0 {
				break
			}
			pruned += removed
			sampleBytes, err = s.sampleBytesLocked()
			if err != nil {
				return pruned, err
			}
		}
	}
	return pruned, nil
}

func (s *Store) activityLocked(probeID, run string, now float64) error {
	_, err := s.db.Exec("UPDATE remote_probe_runs SET last_activity_epoch=MAX(last_activity_epoch,?) "+
		"WHERE probe_id=? AND run=?", now, probeID, run)
	return err
}

// enforceRetentionLocked prunes and snapshots. lockHeld selects whether the
// caller already owns s.mu.
func (s *Store) enforceRetentionLocked(now float64, lockHeld bool) error {
	if !lockHeld {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	if !s.opened || s.db == nil {
		return nil
	}
	pruned := int64(0)
	err := s.transactionLocked(func() error {
		var pruneErr error
		pruned, pruneErr = s.pruneLocked(now, 0)
		return pruneErr
	})
	if err != nil {
		return err
	}
	s.notePrunedLocked(pruned)
	return nil
}

// EnforceRetention prunes on demand and returns the resulting status snapshot.
func (s *Store) EnforceRetention(now *float64) (*Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened || s.db == nil {
		return s.statusSnapshotLocked(), nil
	}
	current := s.now(now)
	pruned := int64(0)
	err := s.transactionLocked(func() error {
		var pruneErr error
		pruned, pruneErr = s.pruneLocked(current, 0)
		return pruneErr
	})
	if err != nil {
		return nil, err
	}
	s.notePrunedLocked(pruned)
	return s.statusSnapshotLocked(), nil
}

// -- counts and byte accounting ---------------------------------------------

func (s *Store) countLocked(table string, probeID *string) (int64, error) {
	query := "SELECT COUNT(*) FROM " + table
	args := []any{}
	if probeID != nil {
		query += " WHERE probe_id=?"
		args = append(args, *probeID)
	}
	var count int64
	if err := s.db.QueryRow(query, args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) sampleBytesLocked() (int64, error) {
	var total int64
	if err := s.db.QueryRow("SELECT COALESCE(SUM(length(body)+?),0) FROM remote_probe_samples",
		SampleRowCharge).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

// capacityLocked applies the three independent admission budgets.
func (s *Store) capacityLocked(probeID string, newRun bool) error {
	runs, err := s.countLocked(TableRuns, nil)
	if err != nil {
		return err
	}
	if newRun {
		probeRuns, err := s.countLocked(TableRuns, &probeID)
		if err != nil {
			return err
		}
		if probeRuns >= s.MaxRunsPerProbe || runs >= s.MaxRunsGlobal ||
			(runs+1)*RunRowCharge > s.RunBudget {
			return &Error{Code: CodeRunCapacity}
		}
	}
	receipts, err := s.countLocked(TableReceipts, nil)
	if err != nil {
		return err
	}
	probeReceipts, err := s.countLocked(TableReceipts, &probeID)
	if err != nil {
		return err
	}
	if probeReceipts >= s.MaxReceiptsPerProbe || receipts >= s.MaxReceiptsGlobal ||
		(receipts+1)*ReceiptRowCharge > s.ReceiptBudget {
		return &Error{Code: CodeReceiptCapacity}
	}
	return nil
}
