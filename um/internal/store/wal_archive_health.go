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
	const stalledSegmentGap = 4
	var currentWAL string
	_ = s.db.QueryRowContext(ctx, `SELECT pg_walfile_name(pg_current_wal_lsn())`).Scan(&currentWAL)
	// If archiving is ON but NOTHING HAS EVER BEEN ARCHIVED, the archiver has never
	// succeeded: either no segment has been switched yet, or the very first attempt is hung.
	// An independent review pointed out that gating the gap check on a non-empty
	// `last_archived_wal` left this case reporting `healthy` forever — the exact
	// "alarm green while archive_command hangs from boot" failure. It is reported as
	// failing, with the segment named, so an operator can look.
	if health.LastArchivedWAL == "" {
		health.State = WALArchiveFailing
		health.Alarm = "wal_archive_stalled"
		if currentWAL != "" {
			health.LastFailedWAL = currentWAL
		}
		return health, nil
	}
	if currentWAL != "" {
		if gap := walSegmentGap(health.LastArchivedWAL, currentWAL); gap > stalledSegmentGap {
			health.State = WALArchiveFailing
			health.Alarm = "wal_archive_stalled"
			return health, nil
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
		return logID<<32 | segID, true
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
