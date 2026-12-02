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
			if health.Alarm != "wal_archive_failing" && health.Alarm != "wal_archive_stalled" &&
				health.Alarm != "wal_archive_unverifiable" {
				t.Fatalf("unexpected alarm code %q; the closed vocabulary is "+
					"{wal_archive_failing, wal_archive_stalled, wal_archive_unverifiable}", health.Alarm)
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
		// Crossing the log id is ONE segment: LOG increments every 256 segments
		// (256 * 16 MiB = 4 GiB), so ...00FF -> ...01000000 is adjacent. An earlier revision
		// combined the fields as LOG<<32|SEG and pinned this as 4294967041, which produced a
		// false stall alarm at every 4 GiB boundary.
		{"0000000100000000000000FF", "000000010000000100000000", 1},
		{"000000010000000000000100", "000000010000000100000001", 1},
		// SEG 1 -> (LOG 1, SEG 1) = index 257, so the gap is 256.
		{"000000010000000000000001", "000000010000000100000001", 256},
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

// TestWALInFirstSegmentDistinguishesFreshFromStalled pins the F5 discriminator.
//
// A fresh cluster reports archived_count=0 / last_archived_wal=NULL / failed_count=0 and sits
// at the FIRST segment of timeline 1. An archiver that has hung since boot reports similar
// counters, but segments have completed and none was archived. Reporting both as `failing`
// false-alarms every healthy new cluster from boot, which trains operators to ignore the
// alarm. These cases hold the boundary fixed.
func TestWALInFirstSegmentDistinguishesFreshFromStalled(t *testing.T) {
	cases := []struct {
		name string
		wal  string
		want bool
	}{
		{"fresh cluster, first segment", "000000010000000000000001", true},
		{"first segment of a new log id", "000000010000000000000000", true},
		{"second segment: a segment completed", "000000010000000000000002", false},
		{"next log id", "000000010000000100000000", false},
		// A later timeline ALSO starts at its own first segment; the TLI is irrelevant here
		{"first segment of timeline 2", "000000020000000000000001", true},
		{"unparseable", "short", false},
	}
	for _, tc := range cases {
		if got := walInFirstSegment(tc.wal); got != tc.want {
			t.Fatalf("%s: walInFirstSegment(%q) = %v, want %v", tc.name, tc.wal, got, tc.want)
		}
	}
}

// TestWALTimelinesDetectsATimelineSwitch pins the F6 guard.
//
// Segment names are TLI(8)+LOG(8)+SEG(8). A timeline switch leaves `last_archived_wal` on the
// OLD timeline and the current segment on the NEW one; the two are incomparable. Ignoring the
// TLI made the gap compute as 0 ("no gap") and a stalled archiver reported HEALTHY — the
// silent PITR loss this gate exists to catch.
func TestWALTimelinesDetectsATimelineSwitch(t *testing.T) {
	from, to, ok := walTimelines("0000000100000000000000FF", "000000020000000000000001")
	if !ok {
		t.Fatal("timelines did not parse")
	}
	if from == to {
		t.Fatalf("a timeline switch was not detected: %d == %d", from, to)
	}
	if from != 1 || to != 2 {
		t.Fatalf("timelines parsed as %d/%d, want 1/2", from, to)
	}
	// Same timeline parses equal, so the gap comparison is used.
	a, b, ok := walTimelines("000000010000000000000004", "00000001000000000000000B")
	if !ok || a != b {
		t.Fatalf("same-timeline pair compared unequal: %d/%d ok=%v", a, b, ok)
	}
}

// TestWalArchiveBacklogNeedsRealDepth pins the F5 grace-window rule.
//
// Reporting `failing` the moment the current segment index exceeds the first one alarmed a
// cluster whose archiver was merely SLOW (a 1-2 s copy per segment), for the few seconds
// between the first completed segment and the first successful archive — and the alarm then
// cleared itself, which trains operators to ignore it. Now, with no recorded failure, the
// alarm requires an actual backlog beyond the shared stall threshold.
func TestWalArchiveBacklogNeedsRealDepth(t *testing.T) {
	cases := []struct {
		name    string
		current string
		want    bool
	}{
		{"brand-new cluster, first segment", "000000010000000000000001", false},
		{"second segment: slow but normal", "000000010000000000000002", false},
		{"four segments: still within the threshold", "000000010000000000000004", false},
		{"five segments: a real backlog", "000000010000000000000005", true},
		{"far behind in a later log id", "000000010000000200000000", true},
		{"unparseable: invent no alarm", "nope", false},
	}
	for _, tc := range cases {
		if got := walArchiveHasBacklog(tc.current); got != tc.want {
			t.Fatalf("%s: walArchiveHasBacklog(%q) = %v, want %v", tc.name, tc.current, got, tc.want)
		}
	}
}
