//go:build linux || windows || darwin

package store

// E3.5 — the ALARM half, and its most important negative case.
//
// Contract gate: "WAL archive failure blocks recycling **and alarms** (fail-closed)".
//
// Two failure modes matter, and they are opposite:
//
//   1. archiving is ON and stalled  -> MUST alarm. Otherwise PITR silently stops working
//      while every dashboard stays green.
//   2. archiving is OFF             -> MUST NOT alarm. A developer/CI cluster has
//      archive_mode off by design; alarming there trains operators to ignore the alarm,
//      which is how the real one gets missed.
//
// The state is a CLOSED vocabulary so the management layer never has to parse free text.

import (
	"context"
	"testing"
)

func TestWALArchiveHealthIsClosedVocabularyAndHonest(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("pg_stat_archiver is a PostgreSQL property")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()

	health, err := st.WALArchiveHealth(ctx)
	if err != nil {
		t.Fatalf("probe archive health: %v", err)
	}

	switch health.State {
	case WALArchiveDisabled:
		// archive_mode is off on this cluster (the usual case for a test/CI server).
		// The decisive assertion: it must NOT be reported as a failure.
		if health.Alarm != "" {
			t.Fatalf("archive_mode=off produced the alarm %q; a deliberate non-production "+
				"configuration must not alarm, or real alarms get ignored", health.Alarm)
		}
		if !health.Allowed() {
			t.Fatal("archive_mode=off was reported as not-allowed")
		}
		t.Log("archive_mode is off: reported as disabled with no alarm (correct)")

	case WALArchiveHealthy, WALArchiveFailing:
		// archiving is on. Then the state must agree with the counters.
		if health.State == WALArchiveHealthy && health.FailedCount > 0 {
			// A failure count alone does not mean "currently failing" (the archiver may
			// have caught up), but it must be justified by last_archived_wal.
			if health.LastArchivedWAL == "" {
				t.Fatalf("reported healthy with failed_count=%d and no last_archived_wal",
					health.FailedCount)
			}
			t.Logf("healthy after %d historical failure(s); last archived %s > last failed %s",
				health.FailedCount, health.LastArchivedWAL, health.LastFailedWAL)
		}
		if health.State == WALArchiveFailing {
			if health.Alarm == "" {
				t.Fatal("the state is `failing` but no alarm code was produced; the " +
					"management layer would have nothing to raise")
			}
			// The closed alarm vocabulary is BOTH codes the probe can emit; asserting a
			// single one would report a correct stall alarm as a broken vocabulary.
			if health.Alarm != "wal_archive_failing" && health.Alarm != "wal_archive_stalled" {
				t.Fatalf("unexpected alarm code %q; the closed vocabulary is "+
					"{wal_archive_failing, wal_archive_stalled}", health.Alarm)
			}
			if health.Allowed() {
				t.Fatal("a failing archive state reported itself as allowed")
			}
			if health.LastFailedWAL == "" {
				t.Fatal("state `failing` with no last_failed_wal, so the operator cannot tell " +
					"which segment is at risk")
			}
			t.Logf("failing archive reported with alarm %q on segment %s",
				health.Alarm, health.LastFailedWAL)
		}

	case WALArchiveUnknown:
		t.Fatalf("the probe returned `unknown` on a reachable cluster: %+v", health)

	default:
		t.Fatalf("state %q is not in the closed vocabulary "+
			"(disabled/healthy/failing/unknown)", health.State)
	}

	// The state must always be one of exactly four values.
	switch health.State {
	case WALArchiveDisabled, WALArchiveHealthy, WALArchiveFailing, WALArchiveUnknown:
	default:
		t.Fatalf("state %q escaped the closed vocabulary", health.State)
	}
}

// TestWALSegmentGapIsExact tests the PRODUCTION gap helper (an earlier version tested a
// copy of the rule that lived in this file, which proved nothing about the shipped code).
func TestWALSegmentGapIsExact(t *testing.T) {
	cases := []struct {
		from, to string
		want     int64
	}{
		{"000000010000000000000004", "000000010000000000000005", 1},
		{"000000010000000000000004", "000000010000000000000004", 0},
		// Crossing the 256-segment boundary within a log id.
		{"0000000100000000000000FE", "000000010000000000000100", 2},
		// Crossing the log id is a 2^32-segment jump, not a small one: the segment name is
		// TLI(8)+LOG(8)+SEG(8), so LOG increments after 4G segments. The helper must report
		// the true distance rather than wrapping.
		{"0000000100000000000000FF", "000000010000000100000000", 4294967041},
		// Backwards / malformed: never a positive gap.
		{"000000010000000000000005", "000000010000000000000004", 0},
		{"short", "000000010000000000000004", 0},
	}
	for _, tc := range cases {
		if got := walSegmentGap(tc.from, tc.to); got != tc.want {
			t.Fatalf("walSegmentGap(%q, %q) = %d, want %d", tc.from, tc.to, got, tc.want)
		}
	}
}
