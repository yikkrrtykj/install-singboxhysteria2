//go:build linux || windows || darwin

package management

// E6 — Center self-monitoring (database + quarantine + ingest health).
//
// Every value here is a BOUNDED catalog/statistics read or an in-process counter.
// Nothing scans application tables: the System page must stay cheap enough to
// refresh while the Center is under load. No DSN, password, SQL text or parameter
// value is ever included.

import (
	"context"
	"strings"
)

// DatabaseHealth is the PostgreSQL projection surfaced on the System page.
type DatabaseHealth struct {
	// Engine is "postgres" for the production runtime.
	Engine string `json:"engine"`
	// ServerVersion is the verified server version string.
	ServerVersion string `json:"server_version"`
	// SchemaVersion is the applied PostgreSQL migration version.
	SchemaVersion int `json:"schema_version"`
	// Durability reports the VERIFIED durability settings, never the configured
	// intent. A value other than "on" here is an alarm.
	Durability map[string]string `json:"durability"`
	// DatabaseSizeBytes is the storage used by this database's relations — every table with
	// its indexes and TOAST, plus the system catalog — summed from the catalogue rather than
	// from `pg_database_size()`, which stats every file in the directory and took 18 s on a
	// database with 26k relation files. It is within 2 % of `pg_database_size` and bounded
	// regardless of row count; WAL is in neither figure.
	DatabaseSizeBytes int64 `json:"database_size_bytes"`
	// ActiveConnections / IdleInTransaction / WaitingLocks are cluster counters
	// scoped to this database.
	ActiveConnections int `json:"active_connections"`
	IdleInTransaction int `json:"idle_in_transaction"`
	WaitingLocks      int `json:"waiting_locks"`
	// DeadlocksTotal is the cumulative count from pg_stat_database.
	DeadlocksTotal int64 `json:"deadlocks_total"`
	// LongestQueryMS is the age of the oldest active query in this database.
	LongestQueryMS int64 `json:"longest_query_ms"`
	// DeadTuples is the summed n_dead_tup across user tables (bloat signal).
	DeadTuples int64 `json:"dead_tuples"`
	// AutovacuumRunning counts autovacuum workers currently active.
	AutovacuumRunning int `json:"autovacuum_running"`
	// PoolMax / PoolOpen / PoolInUse / PoolWaitCount describe the bounded pool.
	PoolMax       int   `json:"pool_max"`
	PoolOpen      int   `json:"pool_open"`
	PoolInUse     int   `json:"pool_in_use"`
	PoolWaitCount int64 `json:"pool_wait_count"`
}

// SystemStatus is the bounded self-monitoring response.
type SystemStatus struct {
	// Database is present only for the PostgreSQL runtime.
	Database *DatabaseHealth `json:"database,omitempty"`
	// Retention is the persisted retention state (degraded/last error).
	Retention RetentionStatusView `json:"retention"`
	// Quarantine is the restore-quarantine state.
	Quarantine QuarantineStatusView `json:"quarantine"`
	// IngestEnabled is the single field the serving path trusts.
	IngestEnabled bool `json:"ingest_enabled"`
	// DiskPressure is the COMPUTED ladder decision (P2-10). It is emitted only when
	// the volume size is configured; otherwise Class is "unknown".
	DiskPressure DiskPressure `json:"disk_pressure"`
	// WALArchive reports whether continuous archiving is keeping up. It is the ONLY
	// signal that PITR capability is degrading — without it a stalled archiver leaves
	// every other dashboard green until the day a restore is needed (contract gate E3.5).
	WALArchive *WALArchiveView `json:"wal_archive,omitempty"`
	// Alarms is a closed vocabulary of active alarm codes.
	Alarms []string `json:"alarms"`
	// Thresholds documents the contract thresholds the alarms compare against.
	Thresholds map[string]int `json:"thresholds"`
}

// WALArchiveView is the bounded projection of the server's archive state.
type WALArchiveView struct {
	State            string `json:"state"`
	ArchivedCount    int64  `json:"archived_count"`
	FailedCount      int64  `json:"failed_count"`
	LastArchivedWAL  string `json:"last_archived_wal,omitempty"`
	LastFailedWAL    string `json:"last_failed_wal,omitempty"`
	LastFailedTimeMS int64  `json:"last_failed_time_ms,omitempty"`
}

// RetentionStatusView is the bounded retention projection.
type RetentionStatusView struct {
	Degraded     bool   `json:"degraded"`
	FailureCount int64  `json:"failure_count"`
	LastRunAt    *int64 `json:"last_run_at,omitempty"`
	LastError    string `json:"last_error,omitempty"`
}

// QuarantineStatusView is the bounded quarantine projection.
type QuarantineStatusView struct {
	State   string   `json:"state"`
	Reasons []string `json:"reasons"`
	// IngestEnabled mirrors SystemStatus.IngestEnabled for the operator UI.
	IngestEnabled bool `json:"ingest_enabled"`
}

// Contract alarm thresholds (percent of the database volume). They mirror the
// frozen disk-pressure ladder; they are reported, never silently changed.
var SystemThresholds = map[string]int{
	"disk_warning_percent":        70,
	"disk_degrade_percent":        80,
	"disk_stop_summaries_percent": 90,
	"disk_emergency_percent":      95,
	"retention_failure_alarm":     3,
}

// SystemStatusView is the read model returned by Service.SystemStatus.
func (s *Service) SystemStatus(ctx context.Context, p Principal) (SystemStatus, error) {
	if err := Authorize(p, ActionSystemRead, ""); err != nil {
		s.auditDenied(ctx, p, ActionSystemRead, "", "system")
		return SystemStatus{}, err
	}
	status := SystemStatus{Thresholds: SystemThresholds, Alarms: []string{}}

	// Database health (PostgreSQL only; SQLite returns no Database block so the
	// UI cannot imply a PostgreSQL cluster exists when it does not).
	//
	// A FAILED probe must alarm. Silently omitting the block would show an operator
	// "no database configured" when the truth is "the database is unreachable".
	if health, err := s.st.PGHealth(ctx); err != nil && s.st.RuntimeDialect() == "postgres" {
		status.Alarms = append(status.Alarms, "database_unavailable")
	} else if err == nil && strings.TrimSpace(health.ServerVersion) != "" {
		status.Database = &DatabaseHealth{
			Engine:            "postgres",
			ServerVersion:     health.ServerVersion,
			SchemaVersion:     health.SchemaVersion,
			Durability:        s.st.DurabilityEvidence(),
			DatabaseSizeBytes: health.DatabaseSize,
			ActiveConnections: health.ActiveConns,
			IdleInTransaction: health.IdleInTxn,
			WaitingLocks:      health.WaitingLocks,
			DeadlocksTotal:    health.DeadlocksTotal,
			LongestQueryMS:    health.LongestQueryMS,
			DeadTuples:        health.DeadTuples,
			AutovacuumRunning: health.AutovacuumCount,
			PoolMax:           health.PoolMax,
			PoolOpen:          health.PoolOpen,
			PoolInUse:         health.PoolInUse,
			PoolWaitCount:     health.PoolWaitCount,
		}
		// Alarm: durability must never silently degrade.
		for key, want := range map[string]string{
			"fsync": "on", "synchronous_commit": "on", "full_page_writes": "on",
		} {
			if status.Database.Durability[key] != want {
				status.Alarms = append(status.Alarms, "durability_"+key+"_not_on")
			}
		}
		if status.Database.IdleInTransaction > 0 {
			status.Alarms = append(status.Alarms, "idle_in_transaction")
		}
		if status.Database.WaitingLocks > 0 {
			status.Alarms = append(status.Alarms, "lock_wait")
		}
		if status.Database.LongestQueryMS > 30_000 {
			status.Alarms = append(status.Alarms, "long_running_query")
		}
		if status.Database.PoolMax > 0 && status.Database.PoolInUse >= status.Database.PoolMax {
			status.Alarms = append(status.Alarms, "pool_exhausted")
		}
	}

	// Disk pressure: report the MEASURED decision.
	//
	// The used side is no longer `pg_database_size` over an operator-supplied constant. That ratio
	// ignored the WAL, the backup target and the temporary workspace sharing the volume, so it
	// could report a comfortable percentage while the filesystem was full. The Center installs a
	// real filesystem monitor (store.DiskSpaceMonitor) and this page reports its decision, so the
	// number the operator reads is the number the ingest gate acted on.
	//
	// With no provider wired there IS no measurement. That is reported as `unknown` with the
	// controlled-protection flag set — never as `normal`, because a zero used-side would compute
	// a comfortable percentage during exactly the incident where the operator needs the truth.
	status.DiskPressure = s.DiskPressureStatus()
	if status.DiskPressure.Alarm != "" {
		status.Alarms = append(status.Alarms, status.DiskPressure.Alarm)
	}
	// A degraded Center must never look healthy. The class already says so, but the alarm list is
	// what an operator's dashboard filters on, so it carries the state too.
	if status.DiskPressure.DegradedMode {
		status.Alarms = append(status.Alarms, "disk_degraded_mode")
	}

	// WAL archive health. A stalled archiver is a PITR capability loss, so it gets its own
	// alarm rather than being folded into the database block. A probe FAILURE is reported as
	// `unknown` and never as healthy.
	if archiver, err := s.st.WALArchiveHealth(ctx); err != nil {
		status.WALArchive = &WALArchiveView{State: string("unknown")}
		status.Alarms = append(status.Alarms, "wal_archive_probe_failed")
	} else {
		status.WALArchive = &WALArchiveView{
			State:            string(archiver.State),
			ArchivedCount:    archiver.ArchivedCount,
			FailedCount:      archiver.FailedCount,
			LastArchivedWAL:  archiver.LastArchivedWAL,
			LastFailedWAL:    archiver.LastFailedWAL,
			LastFailedTimeMS: archiver.LastFailedTimeMS,
		}
		if archiver.Alarm != "" {
			status.Alarms = append(status.Alarms, archiver.Alarm)
		}
	}

	// Retention state.
	if state, err := s.st.GetRetentionState(ctx); err == nil {
		status.Retention = RetentionStatusView{
			Degraded:     state.Degraded,
			FailureCount: state.FailureCount,
			LastRunAt:    state.LastRunAt,
			LastError:    boundedError(state.LastError),
		}
		if state.Degraded {
			status.Alarms = append(status.Alarms, "retention_degraded")
		}
		if state.FailureCount >= int64(SystemThresholds["retention_failure_alarm"]) {
			status.Alarms = append(status.Alarms, "retention_repeated_failure")
		}
	}

	// Quarantine: read through the same gate the serving path uses.
	gate := s.QuarantineStatus()
	status.Quarantine = QuarantineStatusView{
		State: gate.State, Reasons: gate.Reasons, IngestEnabled: gate.IngestEnabled,
	}
	status.IngestEnabled = gate.IngestEnabled
	if !gate.IngestEnabled {
		status.Alarms = append(status.Alarms, "quarantined")
	}
	return status, nil
}

// boundedError keeps an operator-facing error short and free of paths/queries.
func boundedError(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// Never echo anything that looks like a connection string or SQL.
	lower := strings.ToLower(raw)
	for _, forbidden := range []string{"postgres://", "postgresql://", "password", "select ", "insert ", "update "} {
		if strings.Contains(lower, forbidden) {
			return "retention failed (details withheld)"
		}
	}
	if len(raw) > 300 {
		return raw[:300]
	}
	return raw
}
