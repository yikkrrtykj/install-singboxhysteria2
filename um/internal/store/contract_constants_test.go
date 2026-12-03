//go:build linux || windows || darwin

package store

// CONTRACT CONSTANT PINNING (UM-E, E2).
//
// The retention/quota numbers below are FROZEN by
// docs/um/um-a/05-retention-capacity-backup.md. They were verified one by one
// against the document; this test exists so a future refactor cannot silently move
// one of them. A failure here means the implementation and the frozen contract have
// drifted apart — which is a contract change, not a code change.
//
// If the Owner authorises a change, update BOTH the document and this table in the
// same commit so the change is visible in review.

import "testing"

func TestFrozenRetentionConstants(t *testing.T) {
	const (
		day  = int64(24 * 60 * 60)
		hour = int64(60 * 60)
	)
	cases := []struct {
		name     string
		got      int64
		want     int64
		contract string
	}{
		// Policy B: active rolling 30 d by collected_at.
		{"PolicyBActiveRetentionSeconds", PolicyBActiveRetentionSeconds, 30 * day, "05 §1 policy B"},
		// On archive at T the remaining history is kept to T+30 d.
		{"PolicyBArchiveTailSeconds", PolicyBArchiveTailSeconds, 30 * day, "05 §1 policy B"},
		// Transport replay window.
		{"retentionNonceWindow", retentionNonceWindow, 24 * hour, "05 §3 nonce_dedupe 24 h"},
		// 7 d spool + margin.
		{"retentionReportWindow", retentionReportWindow, 8 * day, "05 §3 report_dedupe 8 d"},
		// Activity rows used by the 30-day sweep.
		{"retentionActivityWindow", retentionActivityWindow, 30 * day, "05 §3 report_activity 30 d"},
		// Security audit class.
		{"SecurityRetentionSeconds", SecurityRetentionSeconds, 180 * day, "05 §3 audit 180 d"},
		// Purge tombstone accompanies the audit class.
		{"PurgeTombstoneSeconds", PurgeTombstoneSeconds, 180 * day, "05 §3 purge tombstone 180 d"},
		// Bounded deletion batch.
		{"RetentionBatchRows", RetentionBatchRows, 50000, "05 §4 bounded batches"},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Fatalf("%s = %d, but the frozen contract (%s) requires %d: "+
				"this is a CONTRACT CHANGE, not a code tweak", tc.name, tc.got, tc.contract, tc.want)
		}
	}
}

// TestFrozenQuotaConstants pins the node/event quotas.
func TestFrozenQuotaConstants(t *testing.T) {
	cases := []struct {
		name     string
		got      int64
		want     int64
		contract string
	}{}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Fatalf("%s = %d, but the frozen contract (%s) requires %d",
				tc.name, tc.got, tc.contract, tc.want)
		}
	}
	// The all-events node quota must be one of the contracted tiers, whichever tier the
	// build selects. This is the ONLY place that decides that: pinning an exact value in
	// the table AND accepting a set here would mean the set branch could never run.
	contracted := map[int64]string{
		250: ">=60 GB hard quota",
		150: "40 GB policy-B hard quota",
	}
	if _, ok := contracted[MaxActiveNodesAllEvents]; !ok {
		t.Fatalf("MaxActiveNodesAllEvents = %d, which is not a contracted tier (250 on >=60 GB or 150 on 40 GB)",
			MaxActiveNodesAllEvents)
	}
	// The other three quotas are single frozen values with no ladder.
	for _, pinned := range []struct {
		name string
		got  int64
		want int64
	}{
		{"MaxActiveNodesPerEvent", MaxActiveNodesPerEvent, 100},
		{"MaxArchivedEventsWithData", MaxArchivedEventsWithData, 10},
		{"MaxEventsCatalog", MaxEventsCatalog, 50},
	} {
		if pinned.got != pinned.want {
			t.Fatalf("%s = %d, want %d", pinned.name, pinned.got, pinned.want)
		}
	}
}

// TestFrozenPlanningBasis pins the capacity planning basis and the overlap cap.
//
// The basis is the POSTGRESQL basis from the dated Owner amendment
// `docs/um/um-127/15-postgresql-capacity-amendment.md` (2026-12-03): 32 GiB active, 64 GiB
// active+archive, multiplier unchanged at 2. The frozen `05` text still says 5 GiB / 10 GiB — that
// is the SQLite-era figure, and the amendment is its PostgreSQL override. Pinning 5 GiB here after
// the amendment would make this test assert a number the product no longer budgets against, which
// is worse than not pinning it at all.
func TestFrozenPlanningBasis(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)
	if ActiveOnlyPlanningPayloadBytes != 32*gib {
		t.Fatalf("ActiveOnlyPlanningPayloadBytes = %d, want 32 GiB "+
			"(basis: docs/um/um-127/15-postgresql-capacity-amendment.md §1)",
			ActiveOnlyPlanningPayloadBytes)
	}
	if CombinedPlanningPayloadBytes != 64*gib {
		t.Fatalf("CombinedPlanningPayloadBytes = %d, want 64 GiB (basis: 15 §1)",
			CombinedPlanningPayloadBytes)
	}
	if OverlapBudgetMultiplier != 2 {
		t.Fatalf("OverlapBudgetMultiplier = %d, want 2 (05 §1: overlap <= 2x active-only); the "+
			"amendment re-based the active figure only", OverlapBudgetMultiplier)
	}
	// The combined cap must stay DERIVED from the active cap and the frozen multiplier. A second
	// independent constant is a second thing that can drift away from the formula the overlap
	// guard actually applies.
	if got, want := CombinedPlanningPayloadBytes, OverlapBudgetMultiplier*ActiveOnlyPlanningPayloadBytes; got != want {
		t.Fatalf("CombinedPlanningPayloadBytes = %d, want %d (2x the active basis)", got, want)
	}
}
