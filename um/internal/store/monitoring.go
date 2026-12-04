package store

// UM-D monitoring read layer: bounded, event-scoped read-only queries over the
// existing B1/B2 tables. This file adds NO new source of truth and no writes:
// it only exposes the already-stored snapshot/metrics/events/config/mapping/
// traffic-observation data to the browser plane through closed, bounded query
// shapes. Authorization is resolved before the store is called (scope []string:
// nil = platform-wide, empty = no events), and every method validates ids,
// clamps limits and applies stable ordering.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// UM-D monitoring query bounds. They are deliberately small: a dashboard must
// never be able to pull the whole telemetry history of an event into memory.
const (
	// MonitoringMaxNodes bounds one event-wide node fan-out (UI worst case 150).
	MonitoringMaxNodes = 500
	// MonitoringMaxMetricBuckets bounds chart points per series/request.
	MonitoringMaxMetricBuckets = 600
	// MonitoringMaxTimelineRows bounds one timeline page.
	MonitoringMaxTimelineRows = 500
	// MonitoringMaxEpochRows bounds derived monitor-epoch reset markers.
	MonitoringMaxEpochRows = 200
	// MonitoringMaxGapRows bounds derived observation-gap markers.
	MonitoringMaxGapRows = 200
	// MonitoringMaxConfigRows bounds config-change timeline rows.
	MonitoringMaxConfigRows = 200
	// MonitoringMaxMappingChangeRows bounds mapping-change timeline rows.
	MonitoringMaxMappingChangeRows = 200
	// MonitoringMaxSnapshotBytes bounds one stored snapshot body handled by the
	// monitoring parser (contract bodies are already ingest-bounded).
	MonitoringMaxSnapshotBytes = 1 << 20
	// MonitoringGapBucketSeconds is the derivation resolution for observation
	// gaps (the rev-7 history bucket size). A gap marker is honest at bucket
	// resolution, never an exact outage start.
	MonitoringGapBucketSeconds = int64(900)
	// MonitoringGapThresholdSeconds requires more than two empty buckets.
	MonitoringGapThresholdSeconds = int64(2 * MonitoringGapBucketSeconds)
)

// MonitoringNodeRow is one event-scoped node inventory row enriched with its
// current config, latest snapshot pointer and alias display name.
type MonitoringNodeRow struct {
	NodeID           string
	EventID          string
	NodeClass        string
	State            string
	CreatedAt        int64
	LastSeenAt       *int64
	RetiredAt        *int64
	ConfigVersion    *int64
	CadenceSeconds   *int64
	LatestSnapshotAt *int64
	LatestReportID   string
	Alias            string
}

// MonitoringSnapshotRow is one latest stored snapshot body (base projection).
type MonitoringSnapshotRow struct {
	NodeID      string
	CollectedAt int64
	Body        []byte
}

// MonitoringMetricRow is one retained metrics report body inside the requested
// window (already downsampled by the caller-selected bucket).
type MonitoringMetricRow struct {
	CollectedAt int64
	Body        []byte
}

// MonitoringEventRow is one normalized agent event row.
type MonitoringEventRow struct {
	RowID    int64
	NodeID   string
	At       int64
	Kind     string
	Severity string
	Details  string
}

// MonitoringConfigChangeRow is one effective-dated config version change.
type MonitoringConfigChangeRow struct {
	NodeID         string
	ConfigVersion  int64
	EffectiveFrom  int64
	CadenceSeconds int64
}

// MonitoringEpochResetRow is the first appearance of a new monitor observation
// epoch inside the requested window (zero epoch never counts as an epoch).
type MonitoringEpochResetRow struct {
	NodeID      string
	SourceEpoch string
	FirstSeenAt int64
}

// MonitoringGapRow is a derived observation gap between two 900 s buckets that
// both contain metrics samples for the same node.
type MonitoringGapRow struct {
	NodeID         string
	PreviousBucket int64
	NextBucket     int64
	GapSeconds     int64
}

// MonitoringMappingChangeRow is one immutable route-mapping version.
type MonitoringMappingChangeRow struct {
	WindowsNodeID string
	Version       int64
	EffectiveFrom int64
}

// monitoringScopeClause renders the already-authorized event scope as a SQL
// predicate. nil scope means platform-wide (no predicate); an empty scope
// matches nothing ("0"), never everything.
func monitoringScopeClause(column string, scope []string) (string, []any) {
	if scope == nil {
		return "", nil
	}
	if len(scope) == 0 {
		// Deny-all. Must be a PORTABLE boolean: PostgreSQL rejects a bare integer in an
		// AND expression ("argument of AND must be type boolean"), the same defect class
		// already fixed for the traffic scope.
		return "1=0", nil
	}
	placeholders := make([]string, len(scope))
	args := make([]any, len(scope))
	for i, id := range scope {
		placeholders[i] = "?"
		args[i] = id
	}
	return column + " IN (" + strings.Join(placeholders, ",") + ")", args
}

// QueryPlanForTest returns EXPLAIN QUERY PLAN rows for a monitoring query so
// performance tests can prove that an additive read index is used.
func (s *Store) QueryPlanForTest(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: explain query plan: %w", err)
	}
	defer rows.Close()
	out := make([]string, 0, 8)
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			return nil, fmt.Errorf("store: scan query plan: %w", err)
		}
		out = append(out, detail)
	}
	return out, rows.Err()
}

// SeedNodeConfigForTest creates the default node_configs/node_config_history rows
// for a node inserted directly by a test fixture. Production nodes receive these
// rows through Enroll; runtime code never calls this helper.
func (s *Store) SeedNodeConfigForTest(ctx context.Context, nodeID string, now int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		node, err := tx.NodeTx(ctx, nodeID)
		if err != nil {
			return err
		}
		if _, err := tx.ConfigTx(ctx, nodeID); err == nil {
			return nil
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		cfg, err := defaultNodeConfig(nodeID, node.EventID, node.NodeClass, "", now)
		if err != nil {
			return err
		}
		return insertNodeConfig(ctx, tx.tx, cfg)
	})
}

// SeedMappingVersionForTest appends one immutable route-mapping version with an
// explicit write-time clock so deterministic tests can create past/future
// effective versions without weakening the production "no backdating" rule.
// Runtime code never calls this helper; the production API keeps enforcing that
// effective_from is never in the past.
func (s *Store) SeedMappingVersionForTest(ctx context.Context, eventID, windowsNodeID string, version int, effectiveFrom int64, createdBy string, entries map[string]string, writeNow int64) error {
	return s.createMappingVersion(ctx, eventID, windowsNodeID, version, effectiveFrom, createdBy, entries, writeNow)
}

// ListMonitoringNodes returns the bounded event-scoped node inventory. Order is
// stable (node_class, node_id) so pagination and UI rendering are deterministic.
func (s *Store) ListMonitoringNodes(ctx context.Context, scope []string, eventID string, limit int) ([]MonitoringNodeRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > MonitoringMaxNodes {
		limit = MonitoringMaxNodes
	}
	scopeSQL, scopeArgs := monitoringScopeClause("n.event_id", scope)
	query := `
		SELECT n.node_id, n.event_id, n.node_class, n.state, n.created_at, n.last_seen_at,
		       n.retired_at, c.config_version, c.cadence_seconds,
		       l.collected_at, l.report_id, COALESCE(a.display_name, '')
		FROM nodes n
		LEFT JOIN node_latest l ON l.node_id = n.node_id
		LEFT JOIN node_configs c ON c.node_id = n.node_id
		LEFT JOIN aliases a ON a.event_id = n.event_id AND a.target_type = 'node'
		                   AND a.target_key = n.node_id
		WHERE n.event_id = ?`
	args := []any{eventID}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += " ORDER BY n.node_class, n.node_id LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list monitoring nodes: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringNodeRow, 0, 64)
	for rows.Next() {
		var row MonitoringNodeRow
		var lastSeen, retired, configVersion, cadence, latestAt sql.NullInt64
		var reportID sql.NullString
		if err := rows.Scan(&row.NodeID, &row.EventID, &row.NodeClass, &row.State, &row.CreatedAt,
			&lastSeen, &retired, &configVersion, &cadence, &latestAt, &reportID, &row.Alias); err != nil {
			return nil, fmt.Errorf("store: scan monitoring node: %w", err)
		}
		row.LastSeenAt = scanNullableInt64(lastSeen)
		row.RetiredAt = scanNullableInt64(retired)
		row.ConfigVersion = scanNullableInt64(configVersion)
		row.CadenceSeconds = scanNullableInt64(cadence)
		row.LatestSnapshotAt = scanNullableInt64(latestAt)
		if reportID.Valid {
			row.LatestReportID = reportID.String
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate monitoring nodes: %w", err)
	}
	return out, nil
}

// MonitoringLatestSnapshots returns the current stored snapshot base projection
// for every node of the event (one row per node, bounded). Bodies are trimmed by
// MonitoringMaxSnapshotBytes; a larger body is skipped (the monitoring layer
// treats it as unavailable rather than returning unbounded data).
func (s *Store) MonitoringLatestSnapshots(ctx context.Context, scope []string, eventID string, limit int) ([]MonitoringSnapshotRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > MonitoringMaxNodes {
		limit = MonitoringMaxNodes
	}
	scopeSQL, scopeArgs := monitoringScopeClause("l.event_id", scope)
	query := `
		SELECT l.node_id, s.collected_at, s.payload_json
		FROM node_latest l JOIN snapshots s ON s.id = l.snapshot_id
		WHERE l.event_id = ?`
	args := []any{eventID}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += " ORDER BY l.node_id LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list latest snapshots: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringSnapshotRow, 0, 64)
	for rows.Next() {
		var row MonitoringSnapshotRow
		if err := rows.Scan(&row.NodeID, &row.CollectedAt, &row.Body); err != nil {
			return nil, fmt.Errorf("store: scan latest snapshot: %w", err)
		}
		if len(row.Body) > MonitoringMaxSnapshotBytes {
			row.Body = nil
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate latest snapshots: %w", err)
	}
	return out, nil
}

// MonitoringSnapshotAsOf returns the newest stored snapshot at or before at for
// one node. It never returns an observation later than the requested instant, so
// a historical query cannot be polluted by current state.
func (s *Store) MonitoringSnapshotAsOf(ctx context.Context, scope []string, eventID, nodeID string, at int64) (MonitoringSnapshotRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return MonitoringSnapshotRow{}, err
	}
	if err := validateNodeID("node_id", nodeID); err != nil {
		return MonitoringSnapshotRow{}, err
	}
	if at <= 0 {
		return MonitoringSnapshotRow{}, invalidArgument("at", "must be a positive epoch second")
	}
	scopeSQL, scopeArgs := monitoringScopeClause("s.event_id", scope)
	query := `
		SELECT s.node_id, s.collected_at, s.payload_json
		FROM snapshots s
		WHERE s.node_id = ? AND s.event_id = ? AND s.collected_at <= ?`
	args := []any{nodeID, eventID, at}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += " ORDER BY s.collected_at DESC, s.id DESC LIMIT 1"
	var row MonitoringSnapshotRow
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&row.NodeID, &row.CollectedAt, &row.Body); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return MonitoringSnapshotRow{}, fmt.Errorf("%w: no snapshot at or before %d for node %q", ErrNotFound, at, nodeID)
		}
		return MonitoringSnapshotRow{}, fmt.Errorf("store: snapshot as of: %w", err)
	}
	if len(row.Body) > MonitoringMaxSnapshotBytes {
		row.Body = nil
	}
	return row, nil
}

// MonitoringLatestSnapshotsAsOf returns, for every node of the event, the newest
// stored snapshot at or before at. The per-node correlated lookup is bounded by
// the node page (≤500) and uses the v15 per-node snapshot index; it never scans
// or sorts the event's whole retained snapshot history.
func (s *Store) MonitoringLatestSnapshotsAsOf(ctx context.Context, scope []string, eventID string, at int64, limit int) ([]MonitoringSnapshotRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if at <= 0 {
		return nil, invalidArgument("at", "must be a positive epoch second")
	}
	if limit <= 0 || limit > MonitoringMaxNodes {
		limit = MonitoringMaxNodes
	}
	scopeSQL, scopeArgs := monitoringScopeClause("n.event_id", scope)
	query := `
		SELECT n.node_id, s.collected_at, s.payload_json
		FROM nodes n
		JOIN snapshots s ON s.id = (
			SELECT s2.id FROM snapshots s2
			WHERE s2.node_id = n.node_id AND s2.event_id = n.event_id AND s2.collected_at <= ?
			ORDER BY s2.collected_at DESC, s2.id DESC
			LIMIT 1
		)
		WHERE n.event_id = ?`
	args := []any{at, eventID}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += " ORDER BY n.node_id LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: snapshots as of: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringSnapshotRow, 0, 64)
	for rows.Next() {
		var row MonitoringSnapshotRow
		if err := rows.Scan(&row.NodeID, &row.CollectedAt, &row.Body); err != nil {
			return nil, fmt.Errorf("store: scan snapshot as of: %w", err)
		}
		if len(row.Body) > MonitoringMaxSnapshotBytes {
			row.Body = nil
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate snapshots as of: %w", err)
	}
	return out, nil
}

// MonitoringEpochChange is one observed host counter_epoch transition derived
// from the snapshot history (the metrics reports themselves do not carry the
// epoch, so the snapshot stream is the authoritative epoch marker).
type MonitoringEpochChange struct {
	At    int64
	Epoch string
}

// MonitoringCounterEpochs returns the distinct counter_epoch transitions for a
// node inside a bounded window. The JSON extract is bounded by the window and by
// the result limit; it never scans beyond the requested range.
func (s *Store) MonitoringCounterEpochs(ctx context.Context, scope []string, eventID, nodeID string, from, to int64, limit int) ([]MonitoringEpochChange, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if err := validateNodeID("node_id", nodeID); err != nil {
		return nil, err
	}
	if from < 0 || to <= from {
		return nil, invalidArgument("range", "invalid epoch marker range")
	}
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	scopeSQL, scopeArgs := monitoringScopeClause("event_id", scope)
	query := `
		WITH epochs AS (
			SELECT collected_at,
			       json_extract(payload_json, '$.counter_epoch') AS epoch,
			       LAG(json_extract(payload_json, '$.counter_epoch')) OVER (ORDER BY collected_at, id) AS previous
			FROM snapshots
			WHERE node_id = ? AND event_id = ? AND collected_at >= ? AND collected_at <= ?`
	args := []any{nodeID, eventID, from, to}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += `
		)
		SELECT collected_at, epoch FROM epochs
		WHERE epoch IS NOT NULL AND epoch <> '' AND (previous IS NULL OR epoch <> previous)
		ORDER BY collected_at ASC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: counter epochs: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringEpochChange, 0, 8)
	for rows.Next() {
		var change MonitoringEpochChange
		if err := rows.Scan(&change.At, &change.Epoch); err != nil {
			return nil, fmt.Errorf("store: scan counter epoch: %w", err)
		}
		out = append(out, change)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate counter epochs: %w", err)
	}
	return out, nil
}

// MonitoringMetricHistory returns the last metrics report body per
// `(collected_at / bucketSeconds)` bucket inside a bounded node/window. The
// bucket size chosen by the caller must already satisfy the chart point bound;
// the store clamps it again. Rows are ordered ascending by collected_at.
func (s *Store) MonitoringMetricHistory(ctx context.Context, scope []string, eventID, nodeID string, from, to, bucketSeconds int64, maxPoints int) ([]MonitoringMetricRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if err := validateNodeID("node_id", nodeID); err != nil {
		return nil, err
	}
	if from < 0 || to <= from {
		return nil, invalidArgument("range", "invalid monitoring time range")
	}
	if bucketSeconds < 1 {
		return nil, invalidArgument("bucket_seconds", "bucket must be positive")
	}
	if maxPoints <= 0 || maxPoints > MonitoringMaxMetricBuckets {
		maxPoints = MonitoringMaxMetricBuckets
	}
	if to-from > 30*24*60*60 {
		return nil, invalidArgument("range", "monitoring range exceeds 30 days")
	}
	scopeSQL, scopeArgs := monitoringScopeClause("event_id", scope)
	query := `
		SELECT collected_at, payload_json FROM (
			SELECT collected_at, payload_json,
			       ROW_NUMBER() OVER (
			           PARTITION BY (collected_at / ?)
			           ORDER BY collected_at DESC, report_id DESC) AS rn
			FROM report_metrics
			WHERE node_id = ? AND event_id = ? AND collected_at >= ? AND collected_at <= ?`
	args := []any{bucketSeconds, nodeID, eventID, from, to}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += `
		) WHERE rn = 1
		ORDER BY collected_at ASC
		LIMIT ?`
	args = append(args, maxPoints)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: monitoring metric history: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringMetricRow, 0, maxPoints)
	for rows.Next() {
		var row MonitoringMetricRow
		if err := rows.Scan(&row.CollectedAt, &row.Body); err != nil {
			return nil, fmt.Errorf("store: scan monitoring metrics: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate monitoring metrics: %w", err)
	}
	return out, nil
}

// MonitoringEventRows returns normalized agent events inside a bounded window
// and event scope, newest first.
func (s *Store) MonitoringEventRows(ctx context.Context, scope []string, eventID string, from, to int64, limit int) ([]MonitoringEventRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if from < 0 || to <= from {
		return nil, invalidArgument("range", "invalid monitoring time range")
	}
	if limit <= 0 || limit > MonitoringMaxTimelineRows {
		limit = MonitoringMaxTimelineRows
	}
	scopeSQL, scopeArgs := monitoringScopeClause("event_id", scope)
	query := `
		SELECT report_row_id, node_id, event_at, kind, severity, details_json
		FROM report_events
		WHERE event_id = ? AND event_at >= ? AND event_at <= ?`
	args := []any{eventID, from, to}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += " ORDER BY event_at DESC, report_row_id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: monitoring event rows: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringEventRow, 0, limit)
	for rows.Next() {
		var row MonitoringEventRow
		var severity sql.NullString
		if err := rows.Scan(&row.RowID, &row.NodeID, &row.At, &row.Kind, &severity, &row.Details); err != nil {
			return nil, fmt.Errorf("store: scan monitoring event: %w", err)
		}
		if severity.Valid {
			row.Severity = severity.String
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate monitoring events: %w", err)
	}
	return out, nil
}

// MonitoringConfigChanges returns effective-dated config version changes inside
// a bounded window and event scope, newest first.
func (s *Store) MonitoringConfigChanges(ctx context.Context, scope []string, eventID string, from, to int64, limit int) ([]MonitoringConfigChangeRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if from < 0 || to <= from {
		return nil, invalidArgument("range", "invalid monitoring time range")
	}
	if limit <= 0 || limit > MonitoringMaxConfigRows {
		limit = MonitoringMaxConfigRows
	}
	scopeSQL, scopeArgs := monitoringScopeClause("event_id", scope)
	query := `
		SELECT node_id, config_version, effective_from, cadence_seconds
		FROM node_config_history
		WHERE event_id = ? AND effective_from >= ? AND effective_from <= ?`
	args := []any{eventID, from, to}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += " ORDER BY effective_from DESC, config_version DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: monitoring config changes: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringConfigChangeRow, 0, limit)
	for rows.Next() {
		var row MonitoringConfigChangeRow
		if err := rows.Scan(&row.NodeID, &row.ConfigVersion, &row.EffectiveFrom, &row.CadenceSeconds); err != nil {
			return nil, fmt.Errorf("store: scan monitoring config change: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate monitoring config changes: %w", err)
	}
	return out, nil
}

// MonitoringEpochResets returns the first appearance of each monitor
// observation epoch inside the bounded window (zero epoch never counts).
func (s *Store) MonitoringEpochResets(ctx context.Context, scope []string, eventID string, from, to int64, limit int) ([]MonitoringEpochResetRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if from < 0 || to <= from {
		return nil, invalidArgument("range", "invalid monitoring time range")
	}
	if limit <= 0 || limit > MonitoringMaxEpochRows {
		limit = MonitoringMaxEpochRows
	}
	scopeSQL, scopeArgs := monitoringScopeClause("event_id", scope)
	query := `
		SELECT node_id, source_epoch, MIN(observed_at) AS first_seen
		FROM traffic_observation_reports
		WHERE event_id = ? AND source_epoch <> '00000000000000000000000000000000'
		  AND observed_at >= ? AND observed_at <= ?`
	args := []any{eventID, from, to}
	if scopeSQL != "" {
		query += " AND " + scopeSQL
		args = append(args, scopeArgs...)
	}
	query += `
		GROUP BY node_id, source_epoch
		ORDER BY first_seen DESC, node_id LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: monitoring epoch resets: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringEpochResetRow, 0, limit)
	for rows.Next() {
		var row MonitoringEpochResetRow
		if err := rows.Scan(&row.NodeID, &row.SourceEpoch, &row.FirstSeenAt); err != nil {
			return nil, fmt.Errorf("store: scan monitoring epoch reset: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate monitoring epoch resets: %w", err)
	}
	return out, nil
}

// MonitoringObservationGaps derives observation gaps from the stored metrics
// cadence: consecutive non-empty 900 s buckets more than two buckets apart. The
// result is explicitly a bucket-resolution derivation, never an exact outage
// start/end claim. Callers must bound the range (the service enforces <= 7 days
// for this derivation).
func (s *Store) MonitoringObservationGaps(ctx context.Context, scope []string, eventID string, from, to int64, limit int) ([]MonitoringGapRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if from < 0 || to <= from {
		return nil, invalidArgument("range", "invalid monitoring time range")
	}
	if to-from > 7*24*60*60 {
		return nil, invalidArgument("range", "gap derivation range exceeds 7 days")
	}
	if limit <= 0 || limit > MonitoringMaxGapRows {
		limit = MonitoringMaxGapRows
	}
	scopeSQL, scopeArgs := monitoringScopeClause("event_id", scope)
	query := `
		WITH buckets AS (
			SELECT node_id, (collected_at / ?) * ? AS window_start
			FROM report_metrics
			WHERE event_id = ? AND collected_at >= ? AND collected_at <= ?
			` + func() string {
		if scopeSQL == "" {
			return ""
		}
		return " AND " + scopeSQL
	}() + `
			GROUP BY node_id, window_start
		), lagged AS (
			SELECT node_id, window_start,
			       LAG(window_start) OVER (PARTITION BY node_id ORDER BY window_start) AS previous_start
			FROM buckets
		)
		SELECT node_id, previous_start, window_start, window_start - previous_start
		FROM lagged
		WHERE previous_start IS NOT NULL AND window_start - previous_start > ?
		ORDER BY window_start DESC, node_id LIMIT ?`
	args := []any{MonitoringGapBucketSeconds, MonitoringGapBucketSeconds, eventID, from, to}
	args = append(args, scopeArgs...)
	args = append(args, MonitoringGapThresholdSeconds, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: monitoring observation gaps: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringGapRow, 0, limit)
	for rows.Next() {
		var row MonitoringGapRow
		var previous, next, gap int64
		if err := rows.Scan(&row.NodeID, &previous, &next, &gap); err != nil {
			return nil, fmt.Errorf("store: scan monitoring gap: %w", err)
		}
		row.PreviousBucket = previous
		row.NextBucket = next
		row.GapSeconds = gap
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate monitoring gaps: %w", err)
	}
	return out, nil
}

// MonitoringMappingChanges returns route-mapping version changes inside a
// bounded window (immutable history rows only; never a mutation).
func (s *Store) MonitoringMappingChanges(ctx context.Context, eventID string, from, to int64, limit int) ([]MonitoringMappingChangeRow, error) {
	if err := validateEventID("event_id", eventID); err != nil {
		return nil, err
	}
	if from < 0 || to <= from {
		return nil, invalidArgument("range", "invalid monitoring time range")
	}
	if limit <= 0 || limit > MonitoringMaxMappingChangeRows {
		limit = MonitoringMaxMappingChangeRows
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT windows_node_id, version, effective_from
		FROM route_mapping_versions
		WHERE event_id = ? AND effective_from >= ? AND effective_from <= ?
		ORDER BY effective_from DESC, version DESC LIMIT ?`, eventID, from, to, limit)
	if err != nil {
		return nil, fmt.Errorf("store: monitoring mapping changes: %w", err)
	}
	defer rows.Close()
	out := make([]MonitoringMappingChangeRow, 0, limit)
	for rows.Next() {
		var row MonitoringMappingChangeRow
		if err := rows.Scan(&row.WindowsNodeID, &row.Version, &row.EffectiveFrom); err != nil {
			return nil, fmt.Errorf("store: scan monitoring mapping change: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate monitoring mapping changes: %w", err)
	}
	return out, nil
}
