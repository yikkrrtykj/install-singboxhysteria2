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
	if !strings.EqualFold(strings.TrimSpace(archiveMode), "on") {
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
