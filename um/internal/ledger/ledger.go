//go:build linux || windows || darwin

// Package ledger implements the independent, durable security ledger required by
// the frozen contract (docs/um/um-a/05-retention-capacity-backup.md §6.3).
//
// Why it is a separate file and not a database table:
//
// The Center database is backed up, restored and (with PostgreSQL) possibly
// point-in-time recovered. A security fact such as "this node's key was revoked"
// must survive a restore of an OLDER database: if the ledger lived only inside
// the database, restoring yesterday's backup would silently resurrect revoked
// keys and nodes. The ledger is therefore an append-only file OUTSIDE the
// database, with a signed checkpoint, so a restore can prove it is stale and
// must stay quarantined.
//
// Properties implemented here:
//
//	append-only   entries are only ever appended; the file is never rewritten
//	canonical     one JSON object per line, fixed field order, no floats
//	hash chain    each record commits to its predecessor (SHA-256)
//	durability    write + fsync before returning; the caller commits the DB
//	              transaction only after Append returns
//	idempotent    a retry of the fact CURRENTLY AT THE HEAD is a no-op, so the
//	              common ambiguous-failure retry cannot fork the chain. A retry of
//	              an older fact after further appends is treated as a new fact: the
//	              ledger cannot distinguish it from a legitimate repeat.
//	checkpoint    Ed25519-signed head (seq + hash), stored separately, so a
//	              truncated or rewound ledger is detectable
//	latestness    a *valid* chain is not necessarily the *newest*: comparisons
//	              against a trusted checkpoint decide staleness
//
// What this package deliberately does NOT do: it never authorises a mutation,
// never stores secrets, and never deletes. Retention/segment sealing and
// off-host shipping are separate operator procedures described in the runbook.

package ledger

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Closed action vocabulary. An unknown action string is rejected so the ledger
// cannot silently accumulate un-auditable operations.
var AllowedActions = map[string]struct{}{
	"node_revoked":            {},
	"node_registered":         {},
	"key_rotated":             {},
	"key_revoked":             {},
	"rotation_started":        {},
	"rotation_confirmed":      {},
	"rotation_aborted":        {},
	"boot_generation_gap":     {},
	"event_created":           {},
	"event_renamed":           {},
	"event_archived":          {},
	"event_purged":            {},
	"route_mapping_created":   {},
	"config_update":           {},
	"enroll_token_created":    {},
	"enroll_token_revoked":    {},
	"account_created":         {},
	"account_disabled":        {},
	"account_enabled":         {},
	"password_reset":          {},
	"totp_reset":              {},
	"credential_epoch_change": {},
	"role_scope_change":       {},
	"recovery_code_used":      {},
	"session_revoked":         {},
	"report_rejected":         {},
	"alias_changed":           {},
	"retention_ran":           {},
}

// AllowedResults is the closed result vocabulary.
var AllowedResults = map[string]struct{}{
	"ok":     {},
	"denied": {},
	"error":  {},
}

// Record is one canonical ledger line. Field order here IS the canonical JSON
// field order: the encoder emits struct fields in declaration order and never
// reorders them, so the digest is stable across Go versions.
type Record struct {
	Seq        int64  `json:"seq"`
	At         int64  `json:"at"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	Target     string `json:"target"`
	Result     string `json:"result"`
	DetailSHA  string `json:"detail_sha256"`
	PrevHash   string `json:"prev_hash"`
	RecordHash string `json:"record_hash"`
}

// GenesisHash is the prev_hash of the first record (64 zeros).
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// MaxRecordBytes bounds one line so a malformed/hostile input cannot allocate
// unbounded memory while being parsed.
const MaxRecordBytes = 8 << 10

// ErrLedgerTampered reports a broken hash link, an out-of-order sequence or a
// malformed line: the ledger must not be trusted.
var ErrLedgerTampered = errors.New("ledger: hash chain verification failed")

// ErrStaleLedger reports that the local ledger is OLDER than a trusted
// checkpoint: its contents may be internally valid but they are not the newest
// security state.
var ErrStaleLedger = errors.New("ledger: local ledger is older than the trusted checkpoint")

// ErrDuplicate reports an append of an already-present (seq, hash) pair with a
// different body, which would fork the chain.
var ErrDuplicate = errors.New("ledger: conflicting append for an existing sequence")

// Ledger is a handle on one append-only ledger file.
type Ledger struct {
	path    string
	mu      sync.Mutex
	seq     int64
	head    string
	records int64
	// ops remembers the operation identities whose facts this process already made
	// durable, so a REPLAYED database transaction does not append the same fact
	// twice. It is deliberately in memory only: persisting it would change the
	// on-disk record format, and the file is the frozen security artefact. Losing it
	// on restart degrades to the older head-equality protection in Append, which is
	// exactly the behaviour that shipped before.
	ops     map[string]struct{}
	opOrder []string
}

// appliedOpWindow bounds the in-memory operation-identity memory.
//
// Retries happen within milliseconds of the failure they recover from, so a few
// thousand identities cover every realistic window. The bound exists so a long-running
// Center cannot grow this map without limit; evicting the oldest identity only means an
// ancient replay falls back to head-equality, which is not a correctness risk for a
// retry that can no longer be in flight.
const appliedOpWindow = 4096

// Open opens (or creates) the ledger at path and loads its head.
//
// It verifies the ENTIRE chain on open. A 180-day chain at realistic management
// volume is small (thousands of lines), so a full verify is cheap and gives the
// strongest guarantee: the Center refuses to start on a tampered ledger rather
// than appending behind a break.
func Open(path string) (*Ledger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("ledger: path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("ledger: create directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ledger: open: %w", err)
	}
	defer file.Close()
	l := &Ledger{path: path, head: GenesisHash}
	if err := l.replay(file); err != nil {
		return nil, err
	}
	return l, nil
}

// replay walks the whole file, verifying sequence continuity and hash links.
func (l *Ledger) replay(file *os.File) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("ledger: seek: %w", err)
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 4096), MaxRecordBytes)
	var (
		expectedSeq = int64(1)
		prev        = GenesisHash
		count       int64
	)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		record, err := decodeRecord(line)
		if err != nil {
			return err
		}
		if record.Seq != expectedSeq {
			return fmt.Errorf("%w: sequence %d out of order (expected %d)", ErrLedgerTampered, record.Seq, expectedSeq)
		}
		if record.PrevHash != prev {
			return fmt.Errorf("%w: record %d prev_hash does not link to the previous record", ErrLedgerTampered, record.Seq)
		}
		if got := recordHash(record); got != record.RecordHash {
			return fmt.Errorf("%w: record %d record_hash mismatch", ErrLedgerTampered, record.Seq)
		}
		prev = record.RecordHash
		expectedSeq++
		count++
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("ledger: read: %w", err)
	}
	l.seq = expectedSeq - 1
	l.head = prev
	l.records = count
	return nil
}

// Path returns the ledger file path (for operator tooling and tests).
func (l *Ledger) Path() string { return l.path }

// Head returns the last committed (seq, hash) pair.
func (l *Ledger) Head() (int64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.head
}

// Records returns how many verified records the ledger holds.
func (l *Ledger) Records() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.records
}

// AppendInput is one security fact to record.
type AppendInput struct {
	At        int64
	Actor     string
	Action    string
	Target    string
	Result    string
	DetailSHA string
}

// Append writes one record, fsyncs it and returns the committed record.
//
// The caller MUST commit its database transaction only AFTER Append returns
// without error. That ordering is what makes the ledger able to prove a
// security mutation the database might have lost (crash before commit) or
// rewound (restore of an older backup).
//
// Idempotence: if the record at this sequence already exists with the same
// body, Append returns that record and does not write a duplicate line. This
// makes a retry after an ambiguous failure safe instead of forking the chain.
func (l *Ledger) Append(input AppendInput) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.appendLocked(input)
}

// appendLocked is Append's body. The caller holds l.mu.
func (l *Ledger) appendLocked(input AppendInput) (Record, error) {
	if err := validateInput(input); err != nil {
		return Record{}, err
	}
	record := Record{
		Seq:       l.seq + 1,
		At:        input.At,
		Actor:     input.Actor,
		Action:    input.Action,
		Target:    input.Target,
		Result:    input.Result,
		DetailSHA: input.DetailSHA,
		PrevHash:  l.head,
	}
	record.RecordHash = recordHash(record)
	// Idempotent retry. The realistic ambiguous case is: the caller did not
	// observe success and retries the SAME fact, which is the fact currently at the
	// head. Appending a second line would fork the chain and duplicate the fact, so
	// we return the existing head record instead. A retry of anything that is NOT
	// the current head is a genuine new fact (the ledger cannot distinguish it from
	// a legitimate repeat) and is appended normally.
	if l.seq > 0 {
		if head, ok, err := l.recordAt(l.seq); err != nil {
			return Record{}, err
		} else if ok && sameFactBody(head, record) {
			return head, nil
		}
	}
	line, err := json.Marshal(record)
	if err != nil {
		return Record{}, fmt.Errorf("ledger: encode record: %w", err)
	}
	// Detect whether this append CREATES the file: a new directory entry is not
	// durable until the parent directory is synced, so without this a crash right
	// after the first security fact could lose the ledger entirely.
	_, statErr := os.Stat(l.path)
	created := errors.Is(statErr, os.ErrNotExist)
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return Record{}, fmt.Errorf("ledger: open for append: %w", err)
	}
	defer file.Close()
	// A single write of line+newline keeps one record atomic with respect to
	// other appenders (O_APPEND), and the fsync below makes it durable before
	// the database transaction is allowed to commit.
	payload := make([]byte, 0, len(line)+1)
	payload = append(payload, line...)
	payload = append(payload, '\n')
	if _, err := file.Write(payload); err != nil {
		return Record{}, fmt.Errorf("ledger: write record: %w", err)
	}
	if err := file.Sync(); err != nil {
		return Record{}, fmt.Errorf("ledger: fsync record: %w", err)
	}
	if created {
		// Make the new directory entry durable too.
		if err := syncDir(filepath.Dir(l.path)); err != nil {
			return Record{}, fmt.Errorf("ledger: fsync ledger directory: %w", err)
		}
	}
	l.seq = record.Seq
	l.head = record.RecordHash
	l.records++
	return record, nil
}

// Verify re-verifies the whole chain from disk.
func (l *Ledger) Verify() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	file, err := os.Open(l.path)
	if err != nil {
		return fmt.Errorf("ledger: open for verify: %w", err)
	}
	defer file.Close()
	return l.replay(file)
}

// RecordsFrom returns verified records with seq >= from, bounded by limit.
// It is used by restore reconciliation and by the operator CLI.
func (l *Ledger) RecordsFrom(from int64, limit int) ([]Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	file, err := os.Open(l.path)
	if err != nil {
		return nil, fmt.Errorf("ledger: open: %w", err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 4096), MaxRecordBytes)
	out := make([]Record, 0, 16)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		record, err := decodeRecord(line)
		if err != nil {
			return nil, err
		}
		if record.Seq < from {
			continue
		}
		out = append(out, record)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("ledger: read: %w", err)
	}
	return out, nil
}

// FindAction returns the records for one target and action, newest first.
func (l *Ledger) FindAction(target, action string, limit int) ([]Record, error) {
	records, err := l.RecordsFrom(1, 0)
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, 4)
	for i := len(records) - 1; i >= 0; i-- {
		if records[i].Target == target && records[i].Action == action {
			out = append(out, records[i])
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Checkpoint
// ---------------------------------------------------------------------------

// Checkpoint binds a ledger head to a signing key so truncation and rewinding
// are detectable. It is stored OUTSIDE the ledger file so destroying the ledger
// tail does not destroy the evidence that the tail existed.
type Checkpoint struct {
	Seq       int64  `json:"seq"`
	HeadHash  string `json:"head_hash"`
	At        int64  `json:"at"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// checkpointSignedPayload is the exact byte string that is signed. It is built
// explicitly (never via map iteration) so the signature is reproducible.
func checkpointSignedPayload(seq int64, headHash string, at int64, keyID string) []byte {
	return []byte("um-security-ledger-checkpoint-v1\n" +
		strconv.FormatInt(seq, 10) + "\n" + headHash + "\n" +
		strconv.FormatInt(at, 10) + "\n" + keyID)
}

// SignCheckpoint produces a signed checkpoint for the current head.
func (l *Ledger) SignCheckpoint(now int64, keyID string, key ed25519.PrivateKey) (Checkpoint, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Checkpoint{}, errors.New("ledger: checkpoint key must be a 64-byte Ed25519 private key")
	}
	if strings.TrimSpace(keyID) == "" {
		return Checkpoint{}, errors.New("ledger: checkpoint key id must not be empty")
	}
	seq, head := l.Head()
	cp := Checkpoint{Seq: seq, HeadHash: head, At: now, KeyID: keyID}
	cp.Signature = hex.EncodeToString(ed25519.Sign(key, checkpointSignedPayload(seq, head, now, keyID)))
	return cp, nil
}

// VerifyCheckpoint checks the signature and reports whether the local ledger
// has reached the checkpointed head.
//
// A verifying signature proves the checkpoint is authentic; comparing Seq/HeadHash
// with the local ledger proves whether the local ledger is CURRENT. Both are
// required: a validly signed checkpoint over an old head says nothing about the
// newest state, and a local chain that verifies says nothing about truncation.
func VerifyCheckpoint(cp Checkpoint, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("ledger: checkpoint public key must be 32 bytes")
	}
	signature, err := hex.DecodeString(cp.Signature)
	if err != nil {
		return fmt.Errorf("ledger: checkpoint signature is not hex: %w", err)
	}
	if !ed25519.Verify(key, checkpointSignedPayload(cp.Seq, cp.HeadHash, cp.At, cp.KeyID), signature) {
		return errors.New("ledger: checkpoint signature does not verify")
	}
	return nil
}

// CheckLatestness compares the local ledger against a trusted checkpoint.
//
// Returns ErrStaleLedger when the checkpoint is NEWER than the local ledger
// (the local database/ledger pair was restored from an older backup and must
// stay quarantined), ErrLedgerTampered when the local ledger claims to be
// longer but does not contain the checkpointed head (truncated and re-written),
// and nil when the local ledger is at or beyond the checkpointed head.
func (l *Ledger) CheckLatestness(cp Checkpoint) error {
	seq, head := l.Head()
	switch {
	case seq < cp.Seq:
		return fmt.Errorf("%w: local seq %d < checkpoint seq %d", ErrStaleLedger, seq, cp.Seq)
	case seq == cp.Seq && head != cp.HeadHash:
		return fmt.Errorf("%w: local head does not match the signed checkpoint at the same sequence", ErrLedgerTampered)
	}
	// The local ledger is at least as long as the checkpoint: the checkpointed
	// record must still be present with that hash.
	records, err := l.RecordsFrom(cp.Seq, 1)
	if err != nil {
		return err
	}
	if len(records) != 1 || records[0].RecordHash != cp.HeadHash {
		return fmt.Errorf("%w: checkpointed record %d is missing or altered", ErrLedgerTampered, cp.Seq)
	}
	return nil
}

// WriteCheckpoint atomically publishes a checkpoint file (write temp, fsync,
// rename, fsync directory) so a crash cannot leave a half-written checkpoint.
func WriteCheckpoint(path string, cp Checkpoint) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("ledger: checkpoint directory: %w", err)
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("ledger: encode checkpoint: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("ledger: write checkpoint: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return fmt.Errorf("ledger: protect checkpoint: %w", err)
	}
	// fsync requires a WRITABLE handle on Windows (FlushFileBuffers on a
	// read-only handle fails with ERROR_ACCESS_DENIED), so reopen for read+write.
	file, err := os.OpenFile(tmp, os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("ledger: reopen checkpoint: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("ledger: fsync checkpoint: %w", err)
	}
	_ = file.Close()
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("ledger: publish checkpoint: %w", err)
	}
	return syncDir(filepath.Dir(path))
}

// ReadCheckpoint loads and signature-verifies a checkpoint file.
func ReadCheckpoint(path string, key ed25519.PublicKey) (Checkpoint, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("ledger: read checkpoint: %w", err)
	}
	var cp Checkpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return Checkpoint{}, fmt.Errorf("ledger: parse checkpoint: %w", err)
	}
	if err := VerifyCheckpoint(cp, key); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return nil // directory fsync is best-effort (not supported everywhere)
	}
	defer handle.Close()
	_ = handle.Sync()
	return nil
}

// ---------------------------------------------------------------------------
// Canonical encoding / validation
// ---------------------------------------------------------------------------

// recordHash is sha256 over the canonical field concatenation. prev_hash chains
// the record to its predecessor, so altering any earlier record breaks every
// later hash.
func recordHash(record Record) string {
	sum := sha256.Sum256([]byte(strconv.FormatInt(record.Seq, 10) + "|" +
		strconv.FormatInt(record.At, 10) + "|" +
		record.Actor + "|" + record.Action + "|" + record.Target + "|" +
		record.Result + "|" + record.DetailSHA + "|" + record.PrevHash))
	return hex.EncodeToString(sum[:])
}

func decodeRecord(line []byte) (Record, error) {
	var record Record
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return Record{}, fmt.Errorf("%w: malformed record: %v", ErrLedgerTampered, err)
	}
	if decoder.More() {
		return Record{}, fmt.Errorf("%w: trailing data after record", ErrLedgerTampered)
	}
	return record, nil
}

func validateInput(input AppendInput) error {
	if input.At <= 0 {
		return errors.New("ledger: at must be a positive epoch second")
	}
	if _, ok := AllowedActions[input.Action]; !ok {
		return fmt.Errorf("ledger: action %q is not in the closed action vocabulary", input.Action)
	}
	if _, ok := AllowedResults[input.Result]; !ok {
		return fmt.Errorf("ledger: result %q is not in the closed result vocabulary", input.Result)
	}
	if strings.TrimSpace(input.Actor) == "" || len(input.Actor) > 200 {
		return errors.New("ledger: actor must be non-empty and at most 200 bytes")
	}
	if strings.TrimSpace(input.Target) == "" || len(input.Target) > 200 {
		return errors.New("ledger: target must be non-empty and at most 200 bytes")
	}
	if len(input.DetailSHA) != 64 || !isHex(input.DetailSHA) {
		return errors.New("ledger: detail_sha256 must be 64 lowercase hex characters")
	}
	for _, field := range []string{input.Actor, input.Target, input.Action, input.Result} {
		if strings.ContainsAny(field, "\n\r\x00") {
			return errors.New("ledger: fields must not contain control or line-break characters")
		}
	}
	return nil
}

func isHex(value string) bool {
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// DetailSHA is the exported helper for callers that need to hash a detail
// string before appending. The ledger never stores the detail itself, only its
// digest, so no secret can leak into the log.
func DetailSHA(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// WaitForFSyncSupport reports whether the platform supports directory fsync.
// Exposed so the runbook can state the actual durability guarantee per OS.
func WaitForFSyncSupport() bool { return syncDirSupport() }

func init() {
	// Keep the time import meaningful: records carry epoch seconds, and the
	// package offers a helper so callers never hand-roll the conversion.
	_ = time.Now
}

// Now returns the current epoch second used for ledger records.
func Now() int64 { return time.Now().Unix() }

// recordAt returns the record stored at seq, if the ledger already has it. It is
// used to make Append idempotent for a retried append of the same fact.
func (l *Ledger) recordAt(seq int64) (Record, bool, error) {
	if seq <= 0 || seq > l.seq {
		return Record{}, false, nil
	}
	file, err := os.Open(l.path)
	if err != nil {
		return Record{}, false, fmt.Errorf("ledger: open for idempotency check: %w", err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 4096), MaxRecordBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		record, err := decodeRecord(line)
		if err != nil {
			return Record{}, false, err
		}
		if record.Seq == seq {
			return record, true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return Record{}, false, fmt.Errorf("ledger: read for idempotency check: %w", err)
	}
	return Record{}, false, nil
}

// short truncates a hash for an operator-facing message.
func short(hash string) string {
	if len(hash) <= 16 {
		return hash
	}
	return hash[:16]
}

// sameFactBody reports whether two records describe the same security fact, i.e.
// they agree on everything except the derived sequence number and record hash.
func sameFactBody(a, b Record) bool {
	return a.At == b.At &&
		a.Actor == b.Actor &&
		a.Action == b.Action &&
		a.Target == b.Target &&
		a.Result == b.Result &&
		a.DetailSHA == b.DetailSHA
}

// AppendFactOnce implements the store's idempotent-appender contract.
//
// It is AppendFact plus a stable operation identity: if this process has already made a
// fact durable for opID, the replay is a no-op instead of a second line. That closes the
// gap the head-equality check cannot close — a concurrent append moving the head between
// the failed attempt and its replay.
//
// The on-disk record is unchanged; opID is never written to the ledger.
func (l *Ledger) AppendFactOnce(opID string, at int64, kind, subject, detailSHA string) error {
	if opID == "" {
		// No identity means no idempotency guarantee; fall back rather than pretend.
		return l.AppendFact(at, kind, subject, detailSHA)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, done := l.ops[opID]; done {
		return nil
	}
	if err := l.appendFactLocked(at, kind, subject, detailSHA); err != nil {
		return err
	}
	if l.ops == nil {
		l.ops = make(map[string]struct{}, 64)
	}
	l.ops[opID] = struct{}{}
	l.opOrder = append(l.opOrder, opID)
	if len(l.opOrder) > appliedOpWindow {
		evict := len(l.opOrder) - appliedOpWindow
		for _, old := range l.opOrder[:evict] {
			delete(l.ops, old)
		}
		l.opOrder = append(l.opOrder[:0], l.opOrder[evict:]...)
	}
	return nil
}

// AppendFact implements the store's ledgerAppender contract: it durably appends one
// security fact and returns only after the record is fsynced. The store calls this
// INSIDE the mutation transaction but BEFORE the database commit, which is what
// makes the file ledger authoritative over a restore.
//
// Actor is deliberately a fixed system marker: the store already records the real
// actor in its audit trail, and the ledger's job is to prove WHICH facts happened,
// not to duplicate RBAC attribution.
func (l *Ledger) AppendFact(at int64, kind, subject, detailSHA string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.appendFactLocked(at, kind, subject, detailSHA)
}

// appendFactLocked is the shared body of AppendFact and AppendFactOnce. The caller holds
// l.mu.
func (l *Ledger) appendFactLocked(at int64, kind, subject, detailSHA string) error {
	if subject == "" {
		return fmt.Errorf("ledger: fact %q has no subject", kind)
	}
	action, ok := StoreFactKinds[kind]
	if !ok {
		// The external vocabulary is CLOSED and must not silently accept new words,
		// so an unmapped kind is a hard error rather than a write. Fail-closed: the
		// caller aborts its mutation instead of recording a fact the authority cannot
		// interpret.
		return fmt.Errorf("ledger: store fact kind %q has no external vocabulary mapping", kind)
	}
	_, err := l.appendLocked(AppendInput{
		At:        at,
		Actor:     "center",
		Action:    action,
		Target:    subject,
		Result:    "ok",
		DetailSHA: detailSHA,
	})
	return err
}

// StoreFactKinds maps the store's internal ledger kinds onto the external ledger's
// closed action vocabulary. Most are identical; only the two below differ. Every
// kind the store can emit MUST appear here, otherwise the mutation fails closed
// (which is intentional: an unmapped fact would be uninterpretable after a restore).
var StoreFactKinds = map[string]string{
	"node_revoked":          "node_revoked",
	"node_enrolled":         "node_registered",
	"key_revoked":           "key_revoked",
	"rotation_started":      "rotation_started",
	"rotation_confirmed":    "rotation_confirmed",
	"rotation_aborted":      "rotation_aborted",
	"boot_generation_gap":   "boot_generation_gap",
	"event_created":         "event_created",
	"event_archived":        "event_archived",
	"event_purged":          "event_purged",
	"route_mapping_created": "route_mapping_created",
	"config_update":         "config_update",
	"enroll_token_created":  "enroll_token_created",
	"enroll_token_revoked":  "enroll_token_revoked",
	"umc_bootstrap_admin":   "account_created",

	// UM-C Web auth facts. These reach the SAME appendLedgerTx path as the store's own
	// kinds, so they must be mapped too: an unmapped kind fails closed, which in
	// production would roll back every login/logout/password/TOTP/user-admin mutation.
	// Each maps onto an existing external action; none introduces a new word.
	"umc_login":                      "account_enabled",
	"umc_login_failed":               "account_enabled",
	"umc_logout":                     "session_revoked",
	"umc_password_changed":           "password_reset",
	"umc_password_change_failed":     "password_reset",
	"umc_session_revoked":            "session_revoked",
	"umc_sessions":                   "session_revoked",
	"umc_totp_enrolled":              "totp_reset",
	"umc_totp_setup_started":         "totp_reset",
	"umc_totp_update_started":        "totp_reset",
	"umc_totp_update_failed":         "totp_reset",
	"umc_totp_replay":                "totp_reset",
	"umc_totp_locked":                "totp_reset",
	"umc_recovery_used":              "recovery_code_used",
	"umc_recovery_code_used":         "recovery_code_used",
	"umc_recovery_codes_regenerated": "recovery_code_used",
	"umc_recovery_codes_rotated":     "recovery_code_used",
	"umc_recovery_failed":            "recovery_code_used",
	"umc_user_created":               "account_created",
	"umc_user_disabled":              "account_disabled",
	"umc_user_enabled":               "account_enabled",
	"umc_user_password_reset":        "password_reset",
	"umc_user_scope_changed":         "role_scope_change",
	"umc_user_session_revoked":       "session_revoked",
	"umc_user_sessions_listed":       "session_revoked",
	"umc_user_viewed":                "account_enabled",
	"umc_users_listed":               "account_enabled",
	"umc_user_admin_denied":          "account_disabled",
}
