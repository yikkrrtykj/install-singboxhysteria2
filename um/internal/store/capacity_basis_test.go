package store

// Pin for the PostgreSQL capacity planning basis, per Owner Decision A of
// 2026-12-03 (docs/um/um-127/15-postgresql-capacity-amendment.md).
//
// The 5 GiB / 10 GiB pair described the SQLite design. The measured PostgreSQL
// cost is 1,370.1 B per snapshot row, which projects to 8.93 GiB at the
// contract's 60 s planning cadence, so the Owner re-based the budget rather than
// coarsening the default cadence to 120 s.
//
// These assertions exist so that a later refactor cannot silently drift the
// budget back to the SQLite number, or let the combined figure stop being
// exactly the multiplier applied to the active figure.

import "testing"

func TestPostgresCapacityPlanningBasis(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)

	if ActiveOnlyPlanningPayloadBytes != 32*gib {
		t.Fatalf("ActiveOnlyPlanningPayloadBytes = %d, want 32 GiB "+
			"(basis: docs/um/um-127/15-postgresql-capacity-amendment.md §1)",
			ActiveOnlyPlanningPayloadBytes)
	}
	if CombinedPlanningPayloadBytes != 64*gib {
		t.Fatalf("CombinedPlanningPayloadBytes = %d, want 64 GiB "+
			"(basis: 15 §1)", CombinedPlanningPayloadBytes)
	}
	if OverlapBudgetMultiplier != 2 {
		t.Fatalf("OverlapBudgetMultiplier = %d, want 2: the amendment re-based the "+
			"active figure only and left the policy-B multiplier untouched",
			OverlapBudgetMultiplier)
	}

	// The combined cap must stay derivable from the active cap and the frozen
	// multiplier. A second independent constant that can drift is exactly the
	// failure mode this amendment is trying to avoid.
	if got, want := CombinedPlanningPayloadBytes, OverlapBudgetMultiplier*ActiveOnlyPlanningPayloadBytes; got != want {
		t.Fatalf("CombinedPlanningPayloadBytes = %d, want %d (2x the active basis); "+
			"the combined cap may not be chosen independently of the multiplier", got, want)
	}
}

// TestOverlapBudgetUsesAmendedBasis proves the amended number actually reaches
// the decision path, not just the constant block: an active+archived total just
// under 64 GiB must be allowed and just over must be refused.
func TestOverlapBudgetUsesAmendedBasis(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)

	under := ComputeOverlapBudget(ActiveOnlyPlanningPayloadBytes, 30*gib, 30*gib, 0)
	if under.BudgetBytes != 64*gib {
		t.Fatalf("overlap budget = %d, want 64 GiB", under.BudgetBytes)
	}
	if under.Exceeds() {
		t.Fatalf("60 GiB projected total must not exceed the 64 GiB combined basis")
	}

	over := ComputeOverlapBudget(ActiveOnlyPlanningPayloadBytes, 40*gib, 30*gib, 0)
	if !over.Exceeds() {
		t.Fatalf("70 GiB projected total must exceed the 64 GiB combined basis")
	}
}
