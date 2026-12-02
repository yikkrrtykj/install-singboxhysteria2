//go:build linux || windows || darwin

package store

// E3.5 — WAL ARCHIVE FAILURE MUST BLOCK RECYCLING **AND ALARM**.
//
// Contract gate: "WAL archive failure blocks recycling and alarms (fail-closed)".
//
// The retention half was already true (PostgreSQL keeps the unarchived segment, which the
// archive-failure drill proves). The ALARM half was missing entirely: nothing in the
// self-monitoring surface reported that archiving had stopped. That is the dangerous
// failure mode — PITR silently stops working while every dashboard stays green, and an
// operator only discovers it the day they need to restore.
//
// This probe reads `pg_stat_archiver` (readable by the non-superuser runtime role) and
// reports a CLOSED state, so the management layer can raise a specific alarm instead of
// guessing from a free-text message.

import (
	"context"
	"strings"
)

// WALArchiveState is the closed vocabulary of archive health.
type WALArchiveState string

const (
	// WALArchiveDisabled: archive_mode is off. This is a deliberate non-production
	// configuration (CI, a scratch cluster); it must NOT alarm, because a developer
	// cluster is not expected to archive.
	WALArchiveDisabled WALArchiveState = "disabled"
	// WALArchiveHealthy: the last archiving attempt succeeded.
	WALArchiveHealthy WALArchiveState = "healthy"
	// WALArchiveFailing: at least one segment FAILED and has not been archived since.
	// This is the alarm condition.
	WALArchiveFailing WALArchiveState = "failing"
	// WALArchiveUnknown: the probe itself failed. Never reported as healthy.
	WALArchiveUnknown WALArchiveState = "unknown"
)

// WALArchiveHealth is the measured archive state.
type WALArchiveHealth struct {
	State            WALArchiveState `json:"state"`
	ArchivedCount    int64           `json:"archived_count"`
	FailedCount      int64           `json:"failed_count"`
	LastArchivedWAL  string          `json:"last_archived_wal,omitempty"`
	LastFailedWAL    string          `json:"last_failed_wal,omitempty"`
	LastFailedTimeMS int64           `json:"last_failed_time_ms,omitempty"`
	// Alarm is the closed alarm code to raise, empty when nothing is wrong.
	Alarm string `json:"alarm,omitempty"`
}

// Allowed reports whether the state is one an operator needs to act on.
func (h WALArchiveHealth) Allowed() bool {
	return h.State != WALArchiveFailing
}

// WALArchiveHealth probes the server's archive state.
//
// The decision rule is deliberately narrow: alarm ONLY when archiving is ENABLED and the
// most recent attempt failed. A disabled archive_mode is a configuration choice, not an
// incident, and reporting it as failing would train operators to ignore the alarm.
// stalledSegmentGap is how many WAL segments the archiver may sit behind before the probe
// reports a stall. It is one threshold shared by every branch so they cannot disagree about
// what "far behind" means.
const stalledSegmentGap = 4

// walSegmentsPerLogID is how many WAL segments share one LOG id: PostgreSQL increments the
// LOG field every 256 segments (256 * 16 MiB = 4 GiB of WAL).
const walSegmentsPerLogID = 256

func (s *Store) WALArchiveHealth(ctx context.Context) (WALArchiveHealth, error) {
	var health WALArchiveHealth
	var archiveMode string
	if err := s.db.QueryRowContext(ctx,
		`SELECT setting FROM pg_settings WHERE name = 'archive_mode'`).Scan(&archiveMode); err != nil {
		health.State = WALArchiveUnknown
		return health, err
	}
	// `always` is enabled as well; only `off` is a deliberate non-production choice.
	mode := strings.ToLower(strings.TrimSpace(archiveMode))
	if mode != "on" && mode != "always" {
		health.State = WALArchiveDisabled
		return health, nil
	}

	var lastArchived, lastFailed *string
	// Ask SQL for epoch milliseconds: scanning a timestamptz into a Go type is
	// driver-dependent, and this probe must stay simple.
	var lastFailedMillis *int64
	if err := s.db.QueryRowContext(ctx, `
		SELECT archived_count, failed_count,
		       last_archived_wal, last_failed_wal,
		       (extract(epoch FROM last_failed_time) * 1000)::bigint
		FROM pg_stat_archiver`).Scan(
		&health.ArchivedCount, &health.FailedCount,
		&lastArchived, &lastFailed, &lastFailedMillis); err != nil {
		health.State = WALArchiveUnknown
		return health, err
	}
	if lastArchived != nil {
		health.LastArchivedWAL = *lastArchived
	}
	if lastFailed != nil {
		health.LastFailedWAL = *lastFailed
	}
	if lastFailedMillis != nil {
		health.LastFailedTimeMS = *lastFailedMillis
	}

	// The stall condition: there IS a failed segment, and the same segment has not since
	// been archived successfully. `last_archived_wal` advancing past `last_failed_wal`
	// means the archiver caught up; anything else means it is still behind.
	// A HUNG archive_command (blocked NFS mount, a stalled network copy) produces NO failed
	// attempt: failed_count stays 0 and last_archived_wal simply stops advancing. Relying on
	// the failure counter alone would report `healthy` while PITR is dead. So also compare
	// the CURRENT WAL segment with the last ARCHIVED one: being many segments ahead means
	// the archiver is behind, whether or not it is retrying.
	var currentWAL string
	_ = s.db.QueryRowContext(ctx, `SELECT pg_walfile_name(pg_current_wal_lsn())`).Scan(&currentWAL)
	// NOTHING HAS EVER BEEN ARCHIVED. Two opposite situations produce that, and a review
	// correctly pointed out that reporting both as `failing` false-alarms every healthy new
	// cluster from boot (a fresh cluster has completed no segment yet, so there is nothing to
	// archive and nothing wrong):
	//
	//   (a) NO SEGMENT HAS COMPLETED YET — a brand-new cluster. `failed_count == 0` and the
	//       current segment is still the first one. This is HEALTHY, not an alarm.
	//   (b) THE FIRST ATTEMPT HAS FAILED, or segments have completed and none was archived —
	//       the archiver is not keeping up. This IS the alarm.
	//
	// The discriminator: a failure has been recorded, OR the current WAL has moved past the
	// very first segment. That keeps "hung from boot" alarming while never alarming a
	// correctly configured cluster that simply has not written a full segment yet.
	if health.LastArchivedWAL == "" {
		// Distinguish "nothing has completed yet" from "the archiver is behind", and give a
		// slow-but-working archiver a GRACE window before alarming.
		//
		// An earlier revision alarmed as soon as the current segment index exceeded the first
		// one, so a healthy cluster whose `archive_command` was merely slow (a 1-2 s copy per
		// segment) alarmed for the few seconds between the first completed segment and the
		// first successful archive. A review reproduced exactly that, and a `failing` state
		// that clears itself 45 s later trains operators to ignore the alarm.
		//
		// A recorded FAILURE is unambiguous and alarms immediately. Absent a failure, the
		// alarm requires that the archiver is actually BEHIND — more than `stalledSegmentGap`
		// segments past the segment where archiving should have started — which slow-but-
		// correct archiving does not reach.
		if health.FailedCount > 0 {
			health.State = WALArchiveFailing
			health.Alarm = "wal_archive_failing"
			if currentWAL != "" {
				health.LastFailedWAL = currentWAL
			}
			return health, nil
		}
		if !walArchiveHasBacklog(currentWAL) {
			// Nothing archived yet, nothing failed, and the backlog is not yet alarming:
			// either a brand-new cluster or a slow-but-working archiver.
			health.State = WALArchiveHealthy
			return health, nil
		}
		health.State = WALArchiveFailing
		health.Alarm = "wal_archive_stalled"
		if currentWAL != "" {
			health.LastFailedWAL = currentWAL
		}
		return health, nil
	}
	if currentWAL != "" {
		// A timeline switch makes the two names incomparable: `last_archived_wal` carries the
		// old TLI and the current segment the new one. An earlier version skipped the TLI
		// entirely, so after a switch the gap computed as 0 ("no gap") and a stalled archiver
		// reported HEALTHY — the silent PITR loss this gate exists to catch. If the TLI
		// advanced, the old archive position says nothing about the new timeline, so the gap
		// is unknown and the counter branch below decides.
		fromTLI, toTLI, ok := walTimelines(health.LastArchivedWAL, currentWAL)
		switch {
		case !ok || fromTLI != toTLI:
			// FAIL CLOSED. After a timeline switch the old archive position says nothing about
			// the new timeline, so health cannot be established from the pair. An earlier
			// revision merely fell through to the counter branch, which reports `healthy` when
			// `failed_count == 0` — and a post-failover cluster whose archiver is hung has
			// exactly that shape. That is the silent PITR loss E3.5 exists to catch, on the one
			// cluster shape (post-failover/post-PITR) where archiving matters most.
			health.State = WALArchiveFailing
			health.Alarm = "wal_archive_unverifiable"
			return health, nil
		default:
			if gap := walSegmentGap(health.LastArchivedWAL, currentWAL); gap > stalledSegmentGap {
				health.State = WALArchiveFailing
				health.Alarm = "wal_archive_stalled"
				return health, nil
			}
		}
	}

	switch {
	case health.FailedCount == 0:
		health.State = WALArchiveHealthy
	case health.LastFailedWAL == "":
		// A failure with no recorded segment: cannot reason about it, so do not claim
		// health.
		health.State = WALArchiveFailing
		health.Alarm = "wal_archive_failing"
	case health.LastArchivedWAL == "":
		health.State = WALArchiveFailing
		health.Alarm = "wal_archive_failing"
	case health.LastArchivedWAL == health.LastFailedWAL:
		// The failed segment was later archived: caught up.
		health.State = WALArchiveHealthy
	default:
		// Both are set and differ. Segment names are monotonically increasing hex, so a
		// lexicographic comparison tells which is newer. If the archived one is newer, the
		// archiver recovered.
		if health.LastArchivedWAL > health.LastFailedWAL {
			health.State = WALArchiveHealthy
		} else {
			health.State = WALArchiveFailing
			health.Alarm = "wal_archive_failing"
		}
	}
	return health, nil
}

// walSegmentGap returns how many WAL segments `to` is ahead of `from`.
//
// Segment names are a 24-hex-digit "timeline(8) + log(8) + seg(8)" string with a fixed
// segment size; converting the last two fields to an integer makes the difference exact.
func walSegmentGap(from, to string) int64 {
	parse := func(name string) (int64, bool) {
		if len(name) != 24 {
			return 0, false
		}
		var logID, segID int64
		for _, c := range name[8:16] {
			d, ok := hexDigit(c)
			if !ok {
				return 0, false
			}
			logID = logID*16 + d
		}
		for _, c := range name[16:24] {
			d, ok := hexDigit(c)
			if !ok {
				return 0, false
			}
			segID = segID*16 + d
		}
		// A WAL segment name is TLI(8)+LOG(8)+SEG(8), and LOG increments every 256 segments
		// (256 * 16 MiB = 4 GiB). An earlier revision combined them as `logID<<32 | segID`,
		// which turns the ONE-segment step across a 4 GiB boundary into a bogus gap of
		// 4294967041 and raises a false `wal_archive_stalled` that then clears itself — the
		// "alarm operators learn to ignore" failure. The correct combine is logID*256 + segID.
		return logID*walSegmentsPerLogID + segID, true
	}
	fromID, okFrom := parse(from)
	toID, okTo := parse(to)
	if !okFrom || !okTo || toID < fromID {
		return 0
	}
	return toID - fromID
}

func hexDigit(c rune) (int64, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int64(c - '0'), true
	case c >= 'A' && c <= 'F':
		return int64(c-'A') + 10, true
	case c >= 'a' && c <= 'f':
		return int64(c-'a') + 10, true
	}
	return 0, false
}

// walInFirstSegment reports whether `current` is the FIRST segment of its timeline, i.e. no
// segment can have been completed and handed to the archiver yet.
//
// The segment name is TLI(8)+LOG(8)+SEG(8); a fresh timeline starts at LOG=0, SEG=1 (not 0),
// so "still the first segment" means LOG == 0 and SEG <= 1. Unparseable names return false,
// which is the direction that does NOT hide a stall.
func walInFirstSegment(current string) bool {
	if len(current) != 24 {
		return false
	}
	var logID, segID int64
	for i, c := range current[8:24] {
		d, ok := hexDigit(c)
		if !ok {
			return false
		}
		if i < 8 {
			logID = logID*16 + d
		} else {
			segID = segID*16 + d
		}
	}
	return logID == 0 && segID <= 1
}

// walTimelines returns the timeline IDs of two segment names when both parse.
func walTimelines(from, to string) (int64, int64, bool) {
	parse := func(name string) (int64, bool) {
		if len(name) != 24 {
			return 0, false
		}
		var id int64
		for _, c := range name[0:8] {
			d, ok := hexDigit(c)
			if !ok {
				return 0, false
			}
			id = id*16 + d
		}
		return id, true
	}
	a, okA := parse(from)
	b, okB := parse(to)
	if !okA || !okB {
		return 0, 0, false
	}
	return a, b, true
}

// walArchiveHasBacklog reports whether enough segments have completed since the start of the
// timeline that an archiver with NO recorded failure and NO archived segment must be behind
// rather than merely slow.
//
// With nothing archived ever, the segment where archiving should have begun is the first one
// of the timeline (index <= 1). So the backlog is the current segment index itself; the normal
// stall threshold is reused so the two branches agree on what "far behind" means.
func walArchiveHasBacklog(current string) bool {
	if len(current) != 24 {
		// Unparseable: do not invent an alarm.
		return false
	}
	var logID, segID int64
	for i, c := range current[8:24] {
		d, ok := hexDigit(c)
		if !ok {
			return false
		}
		if i < 8 {
			logID = logID*16 + d
		} else {
			segID = segID*16 + d
		}
	}
	// Segment index within the timeline; a fresh timeline starts at LOG=0, SEG=1.
	index := logID*walSegmentsPerLogID + segID
	return index > stalledSegmentGap
}
