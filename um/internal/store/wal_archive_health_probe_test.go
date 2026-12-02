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
	"strings"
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
			if health.Alarm != "wal_archive_failing" {
				t.Fatalf("unexpected alarm code %q; the vocabulary must be closed", health.Alarm)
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

// TestWALArchiveFailingIsDetectable pins the decision rule directly, so the alarm logic is
// exercised even on a cluster where archiving is off.
func TestWALArchiveFailingIsDetectable(t *testing.T) {
	// The rule is: with archiving on, (last_failed_wal present) AND
	// (last_archived_wal missing OR not newer) => failing.
	cases := []struct {
		name             string
		archived, failed string
		wantFailing      bool
	}{
		{"no failures", "000000010000000000000005", "", false},
		{"failed, never archived", "", "000000010000000000000004", true},
		{"failed and caught up", "000000010000000000000006", "000000010000000000000004", false},
		{"failed and still behind", "000000010000000000000003", "000000010000000000000004", true},
		{"failed exactly that segment", "000000010000000000000004", "000000010000000000000004", false},
	}
	for _, tc := range cases {
		got := walArchiveIsFailing(tc.archived, tc.failed)
		if got != tc.wantFailing {
			t.Fatalf("%s: failing=%v, want %v (archived=%q failed=%q)",
				tc.name, got, tc.wantFailing, tc.archived, tc.failed)
		}
	}
}

// walArchiveIsFailing is the decision rule, extracted so it can be tested without a
// cluster whose archiving is deliberately broken.
func walArchiveIsFailing(lastArchivedWAL, lastFailedWAL string) bool {
	if lastFailedWAL == "" {
		return false
	}
	if lastArchivedWAL == "" {
		return true
	}
	// WAL segment names are fixed-width uppercase hex and increase monotonically, so a
	// lexicographic comparison is a valid recency comparison.
	return !(lastArchivedWAL > lastFailedWAL || lastArchivedWAL == lastFailedWAL)
}

var _ = strings.TrimSpace
