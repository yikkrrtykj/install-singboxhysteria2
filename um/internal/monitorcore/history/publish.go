package history

// The publication-boundary write path.
//
// This is the part of the store the broker actually calls: one decorated
// snapshot in, at most one timeline sample and a bounded set of device-state
// rows out. The rules are transcribed from the oracle's
// `IncidentHistory.on_publish` / `_on_publish_locked` / `_write`, and three of
// them are load-bearing enough to state here:
//
//  1. A sample is written at most once per SampleIntervalSeconds. A publish
//     cadence faster than that must not multiply rows.
//
//  2. A device row is written when its (active, status) pair CHANGES, and
//     otherwise at most once per DeviceHeartbeatSeconds. The reason token
//     records which rule fired, and "first sighting" counts as a change.
//
//  3. A publish that has nothing due writes nothing at all -- no INSERT, no
//     COMMIT, no cleanup. The oracle returns before touching the database, and
//     a write-nothing publish that still bumped last_success_at would report a
//     healthy storage plane that had not been exercised.
//
// Failure containment is the store's existing discipline: a refused write flips
// a sanitized code and never propagates into the publisher.

import (
	"strconv"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// OnPublish is the publisher hook. It never returns an error and never panics
// into the caller: a storage problem must be invisible to the broker beyond the
// health projection.
func (s *Store) OnPublish(snapshot *pyval.Value, version int64) {
	s.mu.Lock()
	if !s.enabled || s.db == nil {
		s.mu.Unlock()
		return
	}
	now := s.clock()

	// Journal ingest rides the SAME publication cadence and runs BEFORE the
	// write-nothing early return below: a quiet publish must still drain the
	// exchange directory.
	//
	// The decision is made under the lock and the pass runs OUTSIDE it.
	// JournalIngest takes s.mu itself, so calling it here would self-deadlock --
	// Go mutexes are not reentrant, and the failure mode is a permanently wedged
	// publisher that no health projection can distinguish from a slow disk.
	ingestDir, ingestDue := s.journalIngestDecisionLocked(now)
	s.mu.Unlock()

	if ingestDue {
		s.JournalIngest(ingestDir, now)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.db == nil {
		// Close raced the ingest pass. Nothing below may touch a closed store,
		// and losing one publication is correct: the next tick carries the same
		// snapshot.
		return
	}

	rows := ProjectDeviceRows(snapshot, s.opts.RunID, now)
	changed := make([]DeviceStateRow, 0, len(rows))
	for _, row := range rows {
		key := DeviceKey{Device: row.Device, Inbound: row.Inbound}
		state, seen := s.deviceState[key]
		switch {
		case !seen:
			row.Reason = ReasonChange
		case state.active != row.ActiveConnections || state.status != statusKey(row.DeviceStatus):
			row.Reason = ReasonChange
		case now-state.writtenAt >= s.heartbeatInterval:
			row.Reason = ReasonHeartbeat
		default:
			continue
		}
		changed = append(changed, row)
	}

	sampleDue := s.lastSampleAt == 0 || now-s.lastSampleAt >= s.sampleInterval
	if !sampleDue && len(changed) == 0 {
		return
	}

	var sample *SampleRow
	if sampleDue {
		projected, ok := ProjectSample(snapshot, s.opts.RunID, version, now)
		if !ok {
			return
		}
		sample = &projected
	}

	if err := s.writePublishLocked(sample, changed); err != nil {
		s.recordFailure(CodeWriteFailed)
		return
	}

	for _, row := range changed {
		s.deviceState[DeviceKey{Device: row.Device, Inbound: row.Inbound}] = deviceState{
			active:    row.ActiveConnections,
			status:    statusKey(row.DeviceStatus),
			writtenAt: now,
		}
	}
	if sampleDue {
		s.lastSampleAt = now
	}

	// The oracle initialises the cleanup clock on the first write and then runs
	// retention on its own slower interval. Doing it here keeps the cadence tied
	// to real publishes instead of to wall-clock ticks in a separate goroutine.
	if s.lastCleanupAt == 0 {
		s.lastCleanupAt = s.clock()
		return
	}
	if now-s.lastCleanupAt >= s.cleanupInterval {
		s.lastCleanupAt = now
		s.cleanupLocked()
	}
}

// writePublishLocked inserts the sample and the device rows in ONE transaction.
//
// One transaction, not several: a partial commit would leave a sample whose
// device rows are missing, and the timeline's per-protocol breakdown is computed
// from those rows -- an operator reading it would see connections that no device
// accounts for.
func (s *Store) writePublishLocked(sample *SampleRow, rows []DeviceStateRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if sample != nil {
		if _, err := tx.Exec(insertSampleSQL, sampleArgs(*sample)...); err != nil {
			return err
		}
	}
	for _, row := range rows {
		if _, err := tx.Exec(insertDeviceStateSQL, deviceStateArgs(row)...); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	s.lastSuccessTS = s.clock()
	s.degraded = false
	s.lastErrorCode = ""
	return nil
}

func sampleArgs(row SampleRow) []any {
	return []any{
		row.Epoch, row.ISOUTC, row.RunID,
		row.MonitorUptimeSeconds, row.SnapshotVersion, row.SnapshotGeneratedAt,
		row.LastSuccessAt, row.CollectorStale, row.APIStatus,
		row.TotalActiveConnections, row.RealityActiveConnections,
		row.Hysteria2ActiveConns, row.OtherActiveConnections,
		row.UplinkRate, row.DownlinkRate,
		row.SkippedEvents, row.DuplicateEvents, row.IdentityConflicts,
		row.AbandonedOnReset,
	}
}

func deviceStateArgs(row DeviceStateRow) []any {
	return []any{
		row.Epoch, row.ISOUTC, row.RunID, row.Device, row.Inbound,
		row.ActiveConnections, row.DeviceStatus,
		row.UplinkRate, row.DownlinkRate, row.UplinkTotal, row.DownlinkTotal,
		row.Reason,
	}
}

// insertSampleSQL names every column explicitly. The column list comes from the
// same const the projection uses, so a column cannot be added to one and not the
// other.
const insertSampleSQL = `INSERT INTO timeline_samples (` +
	`epoch, iso_utc, run_id, ` +
	`monitor_uptime_seconds, snapshot_version, snapshot_generated_at, ` +
	`last_success_at, collector_stale, api_status, ` +
	`total_active_connections, reality_active_connections, ` +
	`hysteria2_active_connections, other_active_connections, ` +
	`uplink_rate, downlink_rate, ` +
	`skipped_events, duplicate_events, identity_conflicts, ` +
	`abandoned_on_reset) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`

const insertDeviceStateSQL = `INSERT INTO device_protocol_states (` +
	`epoch, iso_utc, run_id, device, inbound, ` +
	`active_connections, device_status, ` +
	`uplink_rate, downlink_rate, uplink_total, downlink_total, ` +
	`reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`

// deviceState is the in-memory memory of what was last written for a key.
type deviceState struct {
	active    int64
	status    string
	writtenAt float64
}

// statusKey renders a nullable status column as a comparable token. Without it,
// nil and "" would compare unequal and a device with no status would re-write a
// row on every single publish.
func statusKey(value any) string {
	if value == nil {
		return "\x00absent"
	}
	if text, ok := value.(string); ok {
		return text
	}
	return "\x00" + renderScalar(value)
}

func renderScalar(value any) string {
	switch typed := value.(type) {
	case int64:
		return strconv.FormatInt(typed, 10)
	case float64:
		return strconv.FormatFloat(typed, 'g', -1, 64)
	default:
		return ""
	}
}

// journalIngestDecisionLocked decides whether this publish drains the journal.
//
// It returns the directory to ingest and whether a pass is due, and it has NO
// side effect beyond spending the cadence stamp. The caller must run the pass
// after releasing s.mu: JournalIngest takes the lock itself.
//
// Two properties are transcribed from the oracle:
//
//  1. A host that never activated the journal reader consumes NO cadence stamp
//     and runs no pass. Consuming the stamp would delay the first real pass, and
//     running the pass over an absent directory would report a "clean pass" that
//     clears a real journal degradation the operator has not fixed.
//
//  2. The cadence is one pass per JournalIngestIntervalSeconds, because the
//     reader writes at most one file per poll window.
func (s *Store) journalIngestDecisionLocked(now float64) (string, bool) {
	if s.opts.JournalExchangeDir == "" {
		return "", false
	}
	if !ExchangeProvisioned(s.opts.JournalExchangeDir) {
		return "", false
	}
	if s.lastJournalIngestAt != 0 &&
		now-s.lastJournalIngestAt < s.journalIngestInterval {
		return "", false
	}
	s.lastJournalIngestAt = now
	return s.opts.JournalExchangeDir, true
}
