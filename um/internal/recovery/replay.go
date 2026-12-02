//go:build linux || windows || darwin

package recovery

// E5.7 — REPLAY THE LEDGER'S NEWER SECURITY FACTS BEFORE ENABLING INGEST.
//
// Contract gate: "Post-restore ledger replay re-applies revocations/purges before ingest
// is enabled".
//
// THE GAP THIS CLOSES
// -------------------
// The package documentation described a step 4 — "replays the newer security facts onto
// the database, and only then releases quarantine" — but **no replay function existed**.
// The Center could only refuse and wait for an operator. Fail-closed is safe, but the
// contract asks for the replay, and without it an operator must reconcile by hand under
// incident pressure.
//
// DELIBERATELY ASYMMETRIC
// -----------------------
// Replay is split into two classes and only ONE is automated:
//
//   - RESTRICTIVE facts (`node_revoked`, `key_revoked`, `account_disabled`,
//     `umc_user_disabled`, `enroll_token_revoked`) only REMOVE access. Re-applying one is
//     idempotent and, at worst, revokes something already revoked. These are replayed
//     automatically.
//
//   - DESTRUCTIVE facts (`event_purged`, `event_archived`) DELETE data. If the ledger were
//     misinterpreted, an automatic replay would destroy a restored database. They are
//     therefore NEVER auto-applied: the replay reports them as withheld and the gate stays
//     quarantined until an Owner confirms.
//
// This keeps the package's own promise — "never invents a security fact, never clears a
// revocation" — while making the safe half automatic.

import (
	"context"
	"fmt"
	"sort"
)

// ReplayResult is the outcome of one replay attempt.
type ReplayResult struct {
	// Applied are facts re-applied to the database, oldest first.
	Applied []SecurityFact
	// Withheld are facts that are NOT safe to apply automatically. Their presence keeps
	// quarantine in force until an Owner confirms.
	Withheld []SecurityFact
	// AlreadyCurrent counts pending facts that the observer reported as reflected.
	AlreadyCurrent int
}

// Replayer applies ONE restrictive security fact to the database.
//
// Implementations must be idempotent: replaying an already-applied fact is not an error,
// because the ledger and the database can disagree about ordering across a restore.
type Replayer interface {
	ReplaySecurityFact(ctx context.Context, fact SecurityFact) error
}

// restrictiveFactActions is the closed set this package will re-apply without an Owner.
// A fact NOT in this set is withheld — the default is safe.
var restrictiveFactActions = map[string]bool{
	"node_revoked":         true,
	"key_revoked":          true,
	"account_disabled":     true,
	"umc_user_disabled":    true,
	"enroll_token_revoked": true,
}

// destructiveFactActions are named explicitly so the code reads as a deliberate refusal
// rather than a silent default. They require an Owner decision.
var destructiveFactActions = map[string]bool{
	"event_purged":   true,
	"event_archived": true,
}

// Replay applies the assessable restrictive facts from the assessment.
//
// The assessment must have been produced by the SAME Options/Observer, so `PendingFacts`
// is exactly the set the database does not yet reflect.
func Replay(ctx context.Context, assessment Assessment, replayer Replayer) (ReplayResult, error) {
	if replayer == nil {
		return ReplayResult{}, fmt.Errorf("recovery: replay needs a non-nil Replayer")
	}
	var result ReplayResult
	// Oldest first: a later fact may depend on an earlier one (a key rotation before its
	// revocation, for example), and replaying out of order could be rejected.
	pending := append([]SecurityFact(nil), assessment.PendingFacts...)
	sort.SliceStable(pending, func(i, j int) bool { return pending[i].Seq < pending[j].Seq })

	for _, fact := range pending {
		if destructiveFactActions[fact.Action] {
			result.Withheld = append(result.Withheld, fact)
			continue
		}
		if !restrictiveFactActions[fact.Action] {
			// Unknown action: withhold. Applying an unrecognised fact automatically would
			// be exactly the "invent a security fact" failure the package forbids.
			result.Withheld = append(result.Withheld, fact)
			continue
		}
		if err := replayer.ReplaySecurityFact(ctx, fact); err != nil {
			return result, fmt.Errorf("recovery: replay %s(seq=%d, target=%s): %w",
				fact.Action, fact.Seq, fact.Target, err)
		}
		result.Applied = append(result.Applied, fact)
	}
	return result, nil
}

// ReleasesQuarantine reports whether a replay produced a state that may be released
// WITHOUT an Owner confirmation.
//
// It is deliberately conservative: any withheld fact — destructive or unknown — keeps
// quarantine in force. An empty withholding set is the only automatic-release case.
func (r ReplayResult) ReleasesQuarantine() bool {
	return len(r.Withheld) == 0
}

// Summary renders one operator-facing line. It never contains fact details, only counts
// and, for withheld facts, the action names (which are a closed vocabulary).
func (r ReplayResult) Summary() string {
	withheld := make([]string, 0, len(r.Withheld))
	for _, fact := range r.Withheld {
		withheld = append(withheld, fact.Action)
	}
	sort.Strings(withheld)
	if len(withheld) == 0 {
		return fmt.Sprintf("replayed %d restrictive security fact(s); nothing withheld",
			len(r.Applied))
	}
	return fmt.Sprintf("replayed %d restrictive security fact(s); WITHHELD %d requiring "+
		"Owner confirmation: %v", len(r.Applied), len(withheld), withheld)
}
