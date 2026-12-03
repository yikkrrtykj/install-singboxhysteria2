//go:build linux || windows || darwin

// Package recovery implements the restore-quarantine gate required by the frozen
// contract (docs/um/um-a/05-retention-capacity-backup.md §6.3 and §7).
//
// The problem it solves: restoring a Center backup (or PITR-ing PostgreSQL)
// rewinds the DATABASE to an older instant. Every security fact that happened
// after that instant — a key revocation, a node revocation, an event purge, an
// account disable — would silently disappear, so a restored Center would
// resurrect permissions the operator had already withdrawn.
//
// The gate therefore:
//
//  1. starts the Center in QUARANTINE (machine ingest disabled, mutations
//     refused) unless it can PROVE its security state is current;
//  2. proves currency by reconciling the restored database against the
//     independent security ledger (which lives outside the database and was not
//     rewound by the restore);
//  3. keeps quarantine when the ledger is missing, unverifiable, or NEWER than
//     the database (a valid-but-stale database is still stale);
//  4. REPLAYS pending facts on request, precisely and idempotently. `ReplayPending` applies
//     each fact to the exact object the ledger names, then re-assesses — a replay is never
//     trusted to declare itself successful. A fact whose target the ledger did not record
//     precisely (every `key_revoked` and `enroll_token_revoked` written before the v2 target
//     encoding) is REFUSED rather than approximated: revoking every key of a node or every
//     live token of an event would withdraw credentials the ledger never withdrew. Those
//     facts keep the Center quarantined and an operator in the loop.
//  5. refuses to release quarantine without an explicit operator/Owner
//     confirmation record.
//
// What it deliberately does NOT do: it never invents a security fact, never
// clears a revocation, and never treats "the chain verifies" as "this is the
// newest state".

package recovery

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
)

// State is the quarantine state machine.
type State string

const (
	// StateUnknown means no assessment has run yet: treat as quarantined.
	StateUnknown State = "unknown"
	// StateQuarantined means the Center must not serve machine ingest or accept
	// normal mutations.
	StateQuarantined State = "quarantined"
	// StateReleased means the security state was proven current and reconciled;
	// normal operation may resume.
	StateReleased State = "released"
)

// Reason codes are a closed vocabulary so the operator UI and alarms cannot
// drift.
const (
	ReasonLedgerMissing      = "ledger_missing"
	ReasonLedgerUnverifiable = "ledger_unverifiable"
	ReasonCheckpointInvalid  = "checkpoint_invalid"
	ReasonLedgerStale        = "ledger_older_than_database"
	ReasonDatabaseStale      = "database_older_than_ledger"
	ReasonPendingReplay      = "pending_security_replay"
	ReasonConfirmed          = "operator_confirmed"
	ReasonVerified           = "verified_current"
)

// SecurityFact is one security-relevant record the restored database must still
// reflect. It is derived from the ledger, never from the database.
type SecurityFact struct {
	Seq        int64
	At         int64
	Action     string
	Target     string
	Result     string
	RecordHash string
}

// Assessment is the outcome of comparing the restored database to the ledger.
type Assessment struct {
	State State
	// Reasons is a closed-vocabulary explanation, never free text from a peer.
	Reasons []string
	// LedgerSeq/LedgerHead describe the trusted ledger that was used.
	LedgerSeq  int64
	LedgerHead string
	// DBSecuredThrough is the newest security fact the DATABASE already reflects
	// (the highest ledger sequence whose fact is observable in the database).
	DBSecuredThrough int64
	// PendingFacts are ledger facts the database does not yet reflect, oldest
	// first. They must be replayed (or explicitly acknowledged as already true)
	// before quarantine may be released.
	PendingFacts []SecurityFact
	// CheckpointVerified reports whether a signed checkpoint was available and
	// verified.
	CheckpointVerified bool
}

// FactObserver reports whether the restored database already reflects one
// security fact. Implementations query the store; returning an error keeps the
// Center quarantined (fail closed).
type FactObserver func(ctx context.Context, fact SecurityFact) (bool, error)

// Options configures one assessment.
type Options struct {
	// Ledger is the independent ledger loaded from outside the database.
	Ledger *ledger.Ledger
	// Checkpoint is the signed head that was published alongside the ledger. A nil
	// checkpoint means latestness cannot be proven, which keeps quarantine.
	Checkpoint *ledger.Checkpoint
	// CheckpointKey verifies the checkpoint signature.
	CheckpointKey []byte
	// Observer checks whether the database already reflects a fact.
	Observer FactObserver
	// MaxFacts bounds how many ledger facts are examined in one assessment.
	MaxFacts int
}

// Assess compares the restored database with the trusted ledger.
//
// The returned Assessment always describes a SAFE state: any condition it cannot
// prove results in StateQuarantined, never StateReleased.
func Assess(ctx context.Context, opts Options) (Assessment, error) {
	if opts.Ledger == nil {
		return Assessment{State: StateQuarantined, Reasons: []string{ReasonLedgerMissing}}, nil
	}
	assessment := Assessment{State: StateQuarantined}
	// 1. The ledger must verify. A broken chain is tampering, not staleness.
	if err := opts.Ledger.Verify(); err != nil {
		assessment.Reasons = append(assessment.Reasons, ReasonLedgerUnverifiable)
		return assessment, nil
	}
	seq, head := opts.Ledger.Head()
	assessment.LedgerSeq = seq
	assessment.LedgerHead = head

	// 2. Latestness needs a SIGNED checkpoint. Without one, a truncated ledger
	// looks exactly like a short but valid one.
	if opts.Checkpoint == nil {
		assessment.Reasons = append(assessment.Reasons, ReasonCheckpointInvalid)
		return assessment, nil
	}
	if len(opts.CheckpointKey) == 0 {
		assessment.Reasons = append(assessment.Reasons, ReasonCheckpointInvalid)
		return assessment, nil
	}
	if err := ledger.VerifyCheckpoint(*opts.Checkpoint, opts.CheckpointKey); err != nil {
		assessment.Reasons = append(assessment.Reasons, ReasonCheckpointInvalid)
		return assessment, nil
	}
	assessment.CheckpointVerified = true
	// The checkpoint must be consistent with the ledger we loaded: a checkpoint
	// NEWER than the local ledger means this ledger is not the newest state.
	if err := opts.Ledger.CheckLatestness(*opts.Checkpoint); err != nil {
		switch {
		case errors.Is(err, ledger.ErrStaleLedger):
			assessment.Reasons = append(assessment.Reasons, ReasonLedgerStale)
		default:
			assessment.Reasons = append(assessment.Reasons, ReasonLedgerUnverifiable)
		}
		return assessment, nil
	}

	// 3. Reconcile facts: find the newest ledger fact the database already
	// reflects, and collect everything after it.
	maxFacts := opts.MaxFacts
	if maxFacts <= 0 || maxFacts > 20000 {
		maxFacts = 20000
	}
	facts, err := opts.Ledger.RecordsFrom(1, maxFacts)
	if err != nil {
		assessment.Reasons = append(assessment.Reasons, ReasonLedgerUnverifiable)
		return assessment, nil
	}
	if opts.Observer == nil {
		assessment.Reasons = append(assessment.Reasons, ReasonDatabaseStale)
		return assessment, nil
	}
	// `secured` must be the highest CONTIGUOUS reflected prefix. Taking the MAX
	// reflected sequence instead would let a later fact mask an earlier one that
	// the restored database does not reflect — which is exactly how a revoked node
	// would be resurrected. Walk in order and stop at the first gap.
	secured := int64(0)
	for _, record := range facts {
		if record.Seq != secured+1 {
			// The ledger itself is expected to be contiguous; a hole here is a
			// data-integrity problem, not something to skip past.
			assessment.Reasons = append(assessment.Reasons, ReasonLedgerUnverifiable)
			return assessment, nil
		}
		fact := SecurityFact{Seq: record.Seq, At: record.At, Action: record.Action,
			Target: record.Target, Result: record.Result, RecordHash: record.RecordHash}
		reflected, err := opts.Observer(ctx, fact)
		if err != nil {
			// An unreadable database is not a released one.
			assessment.Reasons = append(assessment.Reasons, ReasonDatabaseStale)
			return assessment, nil
		}
		if !reflected {
			break // everything from here on is pending, in order
		}
		secured = record.Seq
	}
	assessment.DBSecuredThrough = secured
	for _, record := range facts {
		if record.Seq <= secured {
			continue
		}
		assessment.PendingFacts = append(assessment.PendingFacts,
			SecurityFact{Seq: record.Seq, At: record.At, Action: record.Action,
				Target: record.Target, Result: record.Result, RecordHash: record.RecordHash})
	}
	if len(assessment.PendingFacts) > 0 {
		assessment.Reasons = append(assessment.Reasons, ReasonPendingReplay)
		return assessment, nil
	}
	// A release requires covering the ENTIRE ledger. If only the first MaxFacts
	// records were examined, `secured` cannot equal the head, so a revocation in the
	// unexamined tail would be silently skipped. Treat that as unproven rather than
	// released.
	if assessment.DBSecuredThrough != assessment.LedgerSeq {
		assessment.Reasons = append(assessment.Reasons, ReasonPendingReplay)
		return assessment, nil
	}
	assessment.State = StateReleased
	assessment.Reasons = []string{ReasonVerified}
	return assessment, nil
}

// ReplayFunc applies one pending security fact to the restored database.
//
// It MUST be idempotent and MUST refuse anything it cannot identify precisely: a replay
// that guesses would withdraw credentials the ledger never withdrew, which is worse than
// staying quarantined.
type ReplayFunc func(ctx context.Context, fact SecurityFact) error

// ReplayReport records what a replay run achieved, so the operator-facing summary can say
// "three facts applied, one refused because the ledger never recorded which key" instead of
// "replay failed".
type ReplayReport struct {
	Attempted []int64
	Applied   []int64
	// Refused explains every fact the replay declined to apply.
	Refused []ReplayRefusal
}

// ReplayRefusal is one fact the replay would not apply.
type ReplayRefusal struct {
	Seq    int64
	Action string
	Target string
	Reason string
}

// ReplayPending applies the assessment's pending facts in ledger order and then RE-ASSESSES
// the database.
//
// The re-assessment is the point: a replay is not trusted to declare itself successful. The
// returned Assessment is a fresh reconciliation against the same ledger and the same
// checkpoint, so quarantine can only be released by the same proof that was required before
// replay existed.
//
// A refusal or an error stops the run. The caller keeps the Center quarantined and reports
// the refusal — the honest outcome when the ledger does not record enough to act.
func ReplayPending(ctx context.Context, opts Options, replay ReplayFunc) (Assessment, ReplayReport, error) {
	before, err := Assess(ctx, opts)
	if err != nil {
		return before, ReplayReport{}, err
	}
	report := ReplayReport{}
	if len(before.PendingFacts) == 0 {
		return before, report, nil
	}
	if replay == nil {
		return before, report, errors.New("recovery: replay requested with no replay function")
	}
	for _, fact := range before.PendingFacts {
		report.Attempted = append(report.Attempted, fact.Seq)
		if err := replay(ctx, fact); err != nil {
			report.Refused = append(report.Refused, ReplayRefusal{
				Seq: fact.Seq, Action: fact.Action, Target: fact.Target, Reason: err.Error(),
			})
			// Re-assess anyway: facts already applied are durable, and the caller needs an
			// accurate picture of where the database now stands.
			after, assessErr := Assess(ctx, opts)
			if assessErr != nil {
				return before, report, assessErr
			}
			return after, report, fmt.Errorf("recovery: replay refused ledger seq %d (%s): %w",
				fact.Seq, fact.Action, err)
		}
		report.Applied = append(report.Applied, fact.Seq)
	}
	after, err := Assess(ctx, opts)
	if err != nil {
		return before, report, err
	}
	return after, report, nil
}

// Confirmation is the explicit operator/Owner record required to release
// quarantine when the automatic assessment could not prove currency.
//
// It is deliberately verbose: a release after a restore is a security decision,
// and the record is what makes it auditable.
type Confirmation struct {
	// Operator is the authenticated principal that confirmed the release.
	Operator string `json:"operator"`
	// At is the epoch second of the confirmation.
	At int64 `json:"at"`
	// BackupIdentity identifies the backup that was restored (manifest id/sha).
	BackupIdentity string `json:"backup_identity"`
	// LedgerSeq is the ledger head the operator reconciled against.
	LedgerSeq int64 `json:"ledger_seq"`
	// LedgerHead is that head's record hash.
	LedgerHead string `json:"ledger_head"`
	// Acknowledged is the closed set of statements the operator asserts.
	Acknowledged []string `json:"acknowledged"`
	// Note is a short free-text justification (bounded, no secrets).
	Note string `json:"note"`
}

// RequiredAcknowledgements are the statements an operator must assert before a
// manual release. They are deliberately blunt about what is being accepted.
var RequiredAcknowledgements = []string{
	"backup_manifest_sha256_verified",
	"postgres_integrity_verified",
	"schema_version_matches_build",
	"master_key_sentinel_verified",
	"ledger_chain_and_checkpoint_verified",
	"pending_security_facts_replayed_or_confirmed_true",
	"machine_ingest_remains_disabled_until_release",
}

// ValidateConfirmation checks a manual release record. It never releases on a
// partial record.
func ValidateConfirmation(c Confirmation, assessment Assessment) error {
	if strings.TrimSpace(c.Operator) == "" {
		return errors.New("recovery: confirmation requires an operator identity")
	}
	if c.At <= 0 {
		return errors.New("recovery: confirmation requires a positive timestamp")
	}
	if strings.TrimSpace(c.BackupIdentity) == "" {
		return errors.New("recovery: confirmation requires the restored backup identity")
	}
	// A release can never rest on an assessment that proved nothing: the ledger
	// sequence must be real and its signed checkpoint must have verified. Without
	// this, a confirmation carrying seq=0/head="" would match a missing-ledger
	// assessment and release quarantine.
	if !assessment.CheckpointVerified || assessment.LedgerSeq <= 0 || assessment.LedgerHead == "" {
		return errors.New("recovery: the ledger position is unproven (no verified checkpoint); " +
			"quarantine cannot be released by confirmation")
	}
	if strings.TrimSpace(c.BackupIdentity) != "" && c.LedgerSeq == 0 {
		return errors.New("recovery: confirmation must reference the verified ledger head")
	}
	if c.LedgerSeq != assessment.LedgerSeq || c.LedgerHead != assessment.LedgerHead {
		return fmt.Errorf("recovery: confirmation is for ledger seq=%d head=%s but the trusted ledger is seq=%d head=%s",
			c.LedgerSeq, short(c.LedgerHead), assessment.LedgerSeq, short(assessment.LedgerHead))
	}
	provided := map[string]struct{}{}
	for _, ack := range c.Acknowledged {
		provided[ack] = struct{}{}
	}
	missing := make([]string, 0, len(RequiredAcknowledgements))
	for _, required := range RequiredAcknowledgements {
		if _, ok := provided[required]; !ok {
			missing = append(missing, required)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("recovery: confirmation is missing required acknowledgements: %s",
			strings.Join(missing, ", "))
	}
	if len(strings.TrimSpace(c.Note)) == 0 {
		return errors.New("recovery: confirmation requires a justification note")
	}
	if len(c.Note) > 2000 {
		return errors.New("recovery: justification note is too long")
	}
	return nil
}

// Decision is the final gate result the Center acts on.
type Decision struct {
	State State
	// Reasons is a closed vocabulary, safe to show in the operator UI.
	Reasons []string
	// ManualRelease reports whether a validated operator confirmation was used.
	ManualRelease bool
	// IngestEnabled is the only field the serving path should trust.
	IngestEnabled bool
}

// Decide turns an assessment (plus an optional operator confirmation) into the
// serving decision.
//
// Rules, in order:
//   - an automatic "verified current" assessment releases quarantine;
//   - otherwise quarantine stays unless a COMPLETE, matching confirmation exists;
//   - anything unproven stays quarantined.
func Decide(assessment Assessment, confirmation *Confirmation) Decision {
	decision := Decision{State: StateQuarantined, Reasons: assessment.Reasons}
	if assessment.State == StateReleased {
		decision.State = StateReleased
		decision.IngestEnabled = true
		return decision
	}
	if confirmation == nil {
		return decision
	}
	if err := ValidateConfirmation(*confirmation, assessment); err != nil {
		decision.Reasons = append(append([]string{}, assessment.Reasons...), "confirmation_invalid")
		return decision
	}
	decision.State = StateReleased
	decision.ManualRelease = true
	decision.IngestEnabled = true
	decision.Reasons = append(append([]string{}, assessment.Reasons...), ReasonConfirmed)
	return decision
}

// Summary renders a bounded, secret-free description for logs and the operator
// UI. It never includes the note text or any ledger detail hash.
func (d Decision) Summary() string {
	reasons := append([]string{}, d.Reasons...)
	sort.Strings(reasons)
	mode := "automatic"
	if d.ManualRelease {
		mode = "manual"
	}
	return fmt.Sprintf("quarantine=%s ingest_enabled=%t release=%s reasons=%s",
		d.State, d.IngestEnabled, mode, strings.Join(reasons, ","))
}

func short(hash string) string {
	if len(hash) <= 16 {
		return hash
	}
	return hash[:16]
}

var _ = time.Now
