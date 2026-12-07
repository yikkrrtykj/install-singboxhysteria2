package store

// PostgreSQL migration 2: convert the six telemetry tables to monthly range
// partitions (ADR §12.1).
//
// Why this is a migration and not a change to the version-1 schema: version 1 is
// generated from the SQLite v17 dump and is the shape an already-deployed Center
// has. Making version 1 partitioned would give fresh databases a layout that no
// upgrade path ever exercises, so the partitioned end state would be untested in
// the only configuration that matters. One code path converts both.
//
// What the migration has to do, and why each step exists:
//
//  1. Drop the three foreign keys that partitioning makes unenforceable
//     (`node_latest.snapshot_id`, `traffic_observation_reports.snapshot_id`,
//     `traffic_observations.report_row_id`). ADR §12.2 consequence 2 requires this
//     downgrade to be recorded, and `PartitionIntegrityQuery` is the detector that
//     replaces it.
//  2. Denormalise `collected_at` into `traffic_observations`, which is the only one
//     of the six without it. It is the partition key, so it must be present and
//     NOT NULL; an orphan child row is refused rather than given an invented key.
//  3. Rebuild each table as a partitioned parent with a composite primary key that
//     includes `collected_at` (PostgreSQL requires the partition key in every
//     unique constraint).
//  4. Copy the rows with `OVERRIDING SYSTEM VALUE` so the identity values survive,
//     then resynchronise each sequence. Copying ids matters: `node_latest` and
//     `traffic_observation_reports` reference them by value now that the FKs are
//     gone.
//  5. Recreate the view that depends on the traffic tables.
//
// Partition creation is generated per-month from the data that is actually present
// plus the coverage window, so a database holding history older than the retention
// horizon still converts instead of failing with "no partition found".

import (
	"context"
	"fmt"
	"time"
)

// tableConversion is one table's rebuild recipe.
type tableConversion struct {
	table string
	// teardown drops the old relation's constraints and indexes whose names the
	// rebuilt relation reuses.
	teardown []string
	// body creates the partitioned parent.
	body string
	// copy moves the rows across. It must be an INSERT ... SELECT with explicit
	// column lists and OVERRIDING SYSTEM VALUE for identity tables.
	copy string
	// sequence resynchronises the identity sequence, if the table has one.
	sequence string
	// indexes recreate the parent indexes (each leaf inherits them).
	indexes []string
}

// postgresPartitionMigrationStatements builds migration 2 for this database.
func (s *Store) postgresPartitionMigrationStatements(ctx context.Context, now time.Time) ([]string, error) {
	months, err := s.partitionMonthsToCreate(ctx, now)
	if err != nil {
		return nil, err
	}

	var st []string

	// 0. The view depends on both traffic tables, so it must go before any table is
	// rebuilt and come back afterwards. Dropping it first is not cosmetic: DROP
	// TABLE on a relation a view selects from fails with 2BP01.
	st = append(st, `DROP VIEW IF EXISTS traffic_history_view`)

	// 1. The three FKs partitioning makes unenforceable.
	st = append(st,
		`ALTER TABLE node_latest DROP CONSTRAINT IF EXISTS node_latest_snapshot_id_fkey`,
		`ALTER TABLE traffic_observation_reports DROP CONSTRAINT IF EXISTS traffic_observation_reports_snapshot_id_fkey`,
		`ALTER TABLE traffic_observations DROP CONSTRAINT IF EXISTS traffic_observations_report_row_id_fkey`,
	)

	// 2. collected_at becomes part of traffic_observations' identity.
	st = append(st,
		`ALTER TABLE traffic_observations ADD COLUMN IF NOT EXISTS collected_at BIGINT`,
		`UPDATE traffic_observations o SET collected_at = r.collected_at
		   FROM traffic_observation_reports r
		  WHERE r.report_row_id = o.report_row_id AND o.collected_at IS NULL`,
		`DO $$
		 BEGIN
		   IF EXISTS (SELECT 1 FROM traffic_observations WHERE collected_at IS NULL) THEN
		     RAISE EXCEPTION 'traffic_observations has orphan rows: no parent report for some report_row_id';
		   END IF;
		 END $$`,
		`ALTER TABLE traffic_observations ALTER COLUMN collected_at SET NOT NULL`,
	)

	for _, c := range partitionTableConversions() {
		st = append(st, c.teardown...)
		st = append(st, c.body)
		for _, m := range months {
			ddl, err := CreatePartitionSQL(c.table, m)
			if err != nil {
				return nil, err
			}
			st = append(st, ddl)
		}
		st = append(st, c.copy)
		if c.sequence != "" {
			st = append(st, c.sequence)
		}
		st = append(st, c.indexes...)
	}

	// 5. The view is recreated last, once both traffic tables are partitioned.
	st = append(st, trafficHistoryViewSQL)

	return st, nil
}

func partitionTableConversions() []tableConversion {
	return []tableConversion{
		{
			table: "snapshots",
			teardown: []string{
				`ALTER TABLE snapshots RENAME TO snapshots_old`,
				`ALTER TABLE snapshots_old DROP CONSTRAINT IF EXISTS snapshots_node_id_fkey`,
				`ALTER TABLE snapshots_old DROP CONSTRAINT IF EXISTS snapshots_node_id_report_id_key`,
				`ALTER TABLE snapshots_old DROP CONSTRAINT IF EXISTS snapshots_pkey`,
				`DROP INDEX IF EXISTS idx_snapshots_node_collected`,
			},
			body: `CREATE TABLE snapshots (
			id BIGINT GENERATED ALWAYS AS IDENTITY,
			node_id TEXT NOT NULL REFERENCES nodes(node_id),
			event_id TEXT NOT NULL,
			node_class TEXT NOT NULL CHECK (node_class IN ('linux_vps','windows_terminal')),
			report_id TEXT NOT NULL,
			collected_at BIGINT NOT NULL,
			received_at BIGINT NOT NULL,
			body_sha256 TEXT NOT NULL,
			payload_json BYTEA NOT NULL,
			PRIMARY KEY (id, collected_at),
			UNIQUE (node_id, report_id, collected_at)
		) PARTITION BY RANGE (collected_at)`,
			copy: `INSERT INTO snapshots (id,node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json)
				OVERRIDING SYSTEM VALUE
				SELECT id,node_id,event_id,node_class,report_id,collected_at,received_at,body_sha256,payload_json FROM snapshots_old`,
			sequence: `SELECT setval(pg_get_serial_sequence('snapshots','id'), COALESCE((SELECT max(id) FROM snapshots),0)+1, false)`,
			indexes: []string{
				`DROP TABLE snapshots_old`,
				`CREATE INDEX idx_snapshots_node_collected ON snapshots(node_id, collected_at)`,
			},
		},
		{
			table: "report_metrics",
			teardown: []string{
				`ALTER TABLE report_metrics RENAME TO report_metrics_old`,
				`ALTER TABLE report_metrics_old DROP CONSTRAINT IF EXISTS report_metrics_node_id_fkey`,
				`ALTER TABLE report_metrics_old DROP CONSTRAINT IF EXISTS report_metrics_pkey`,
				`DROP INDEX IF EXISTS idx_report_metrics_event_collected`,
				`DROP INDEX IF EXISTS idx_report_metrics_node_collected`,
			},
			body: `CREATE TABLE report_metrics (
			node_id TEXT NOT NULL REFERENCES nodes(node_id),
			event_id TEXT NOT NULL,
			report_id TEXT NOT NULL,
			collected_at BIGINT NOT NULL,
			received_at BIGINT NOT NULL,
			body_sha256 TEXT NOT NULL,
			payload_json BYTEA NOT NULL,
			PRIMARY KEY (node_id, report_id, collected_at)
		) PARTITION BY RANGE (collected_at)`,
			copy: `INSERT INTO report_metrics (node_id,event_id,report_id,collected_at,received_at,body_sha256,payload_json)
				SELECT node_id,event_id,report_id,collected_at,received_at,body_sha256,payload_json FROM report_metrics_old`,
			indexes: []string{
				`DROP TABLE report_metrics_old`,
				`CREATE INDEX idx_report_metrics_event_collected ON report_metrics(event_id, collected_at)`,
				`CREATE INDEX idx_report_metrics_node_collected ON report_metrics(node_id, collected_at)`,
			},
		},
		{
			table: "report_event_reports",
			teardown: []string{
				`ALTER TABLE report_event_reports RENAME TO report_event_reports_old`,
				`ALTER TABLE report_event_reports_old DROP CONSTRAINT IF EXISTS report_event_reports_node_id_fkey`,
				`ALTER TABLE report_event_reports_old DROP CONSTRAINT IF EXISTS report_event_reports_pkey`,
				`DROP INDEX IF EXISTS idx_report_event_reports_event`,
			},
			body: `CREATE TABLE report_event_reports (
			node_id TEXT NOT NULL REFERENCES nodes(node_id),
			event_id TEXT NOT NULL,
			report_id TEXT NOT NULL,
			collected_at BIGINT NOT NULL,
			received_at BIGINT NOT NULL,
			body_sha256 TEXT NOT NULL,
			payload_json BYTEA NOT NULL,
			PRIMARY KEY (node_id, report_id, collected_at)
		) PARTITION BY RANGE (collected_at)`,
			copy: `INSERT INTO report_event_reports (node_id,event_id,report_id,collected_at,received_at,body_sha256,payload_json)
				SELECT node_id,event_id,report_id,collected_at,received_at,body_sha256,payload_json FROM report_event_reports_old`,
			indexes: []string{
				`DROP TABLE report_event_reports_old`,
				`CREATE INDEX idx_report_event_reports_event ON report_event_reports(event_id, collected_at)`,
			},
		},
		{
			table: "report_events",
			teardown: []string{
				`ALTER TABLE report_events RENAME TO report_events_old`,
				`ALTER TABLE report_events_old DROP CONSTRAINT IF EXISTS report_events_node_id_fkey`,
				`ALTER TABLE report_events_old DROP CONSTRAINT IF EXISTS report_events_pkey`,
				`ALTER TABLE report_events_old DROP CONSTRAINT IF EXISTS report_events_node_id_report_id_event_id_json_key`,
				`DROP INDEX IF EXISTS idx_report_events_event_at`,
				`DROP INDEX IF EXISTS idx_report_events_node_collected`,
			},
			body: `CREATE TABLE report_events (
			report_row_id BIGINT GENERATED ALWAYS AS IDENTITY,
			node_id TEXT NOT NULL REFERENCES nodes(node_id),
			event_id TEXT NOT NULL,
			report_id TEXT NOT NULL,
			collected_at BIGINT NOT NULL,
			received_at BIGINT NOT NULL,
			event_id_json TEXT NOT NULL,
			event_at BIGINT NOT NULL,
			kind TEXT NOT NULL,
			severity TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
			details_json TEXT NOT NULL,
			PRIMARY KEY (report_row_id, collected_at),
			UNIQUE (node_id, report_id, event_id_json, collected_at)
		) PARTITION BY RANGE (collected_at)`,
			copy: `INSERT INTO report_events (report_row_id,node_id,event_id,report_id,collected_at,received_at,event_id_json,event_at,kind,severity,details_json)
				OVERRIDING SYSTEM VALUE
				SELECT report_row_id,node_id,event_id,report_id,collected_at,received_at,event_id_json,event_at,kind,severity,details_json FROM report_events_old`,
			sequence: `SELECT setval(pg_get_serial_sequence('report_events','report_row_id'), COALESCE((SELECT max(report_row_id) FROM report_events),0)+1, false)`,
			indexes: []string{
				`DROP TABLE report_events_old`,
				`CREATE INDEX idx_report_events_event_at ON report_events(event_id, event_at)`,
				`CREATE INDEX idx_report_events_node_collected ON report_events(node_id, collected_at)`,
			},
		},
		{
			table: "traffic_observation_reports",
			teardown: []string{
				`ALTER TABLE traffic_observation_reports RENAME TO tor_old`,
				`ALTER TABLE tor_old DROP CONSTRAINT IF EXISTS traffic_observation_reports_pkey`,
				`ALTER TABLE tor_old DROP CONSTRAINT IF EXISTS traffic_observation_reports_node_id_report_id_key`,
				`DROP INDEX IF EXISTS idx_traffic_reports_collected`,
				`DROP INDEX IF EXISTS idx_traffic_reports_event_node_observed`,
				`DROP INDEX IF EXISTS idx_traffic_reports_node_observed`,
			},
			body: `CREATE TABLE traffic_observation_reports (
			report_row_id BIGINT GENERATED ALWAYS AS IDENTITY,
			node_id TEXT NOT NULL,
			event_id TEXT NOT NULL,
			report_id TEXT NOT NULL,
			snapshot_id BIGINT NOT NULL,
			source TEXT NOT NULL CHECK (source = 'monitor_readonly_export'),
			source_epoch TEXT NOT NULL CHECK (length(source_epoch) = 32),
			sequence BIGINT NOT NULL CHECK (sequence BETWEEN 0 AND 9007199254740991),
			observed_at BIGINT NOT NULL,
			collected_at BIGINT NOT NULL,
			received_at BIGINT NOT NULL,
			availability TEXT NOT NULL CHECK (availability IN ('ok','partial','unavailable')),
			freshness TEXT NOT NULL CHECK (freshness IN ('fresh','stale','unavailable')),
			active_connections BIGINT CHECK (active_connections IS NULL OR active_connections BETWEEN 0 AND 1000000),
			rate_window_seconds DOUBLE PRECISION CHECK (rate_window_seconds IS NULL OR rate_window_seconds > 0),
			counter_scope TEXT NOT NULL CHECK (counter_scope = 'observation_epoch'),
			exactness TEXT NOT NULL CHECK (exactness = 'lower_bound'),
			bytes_estimate BIGINT NOT NULL CHECK (bytes_estimate >= 0),
			PRIMARY KEY (report_row_id, collected_at),
			UNIQUE (node_id, report_id, collected_at)
		) PARTITION BY RANGE (collected_at)`,
			copy: `INSERT INTO traffic_observation_reports (report_row_id,node_id,event_id,report_id,snapshot_id,source,source_epoch,sequence,observed_at,collected_at,received_at,availability,freshness,active_connections,rate_window_seconds,counter_scope,exactness,bytes_estimate)
				OVERRIDING SYSTEM VALUE
				SELECT report_row_id,node_id,event_id,report_id,snapshot_id,source,source_epoch,sequence,observed_at,collected_at,received_at,availability,freshness,active_connections,rate_window_seconds,counter_scope,exactness,bytes_estimate FROM tor_old`,
			sequence: `SELECT setval(pg_get_serial_sequence('traffic_observation_reports','report_row_id'), COALESCE((SELECT max(report_row_id) FROM traffic_observation_reports),0)+1, false)`,
			indexes: []string{
				`DROP TABLE tor_old`,
				`CREATE INDEX idx_traffic_reports_collected ON traffic_observation_reports(collected_at)`,
				`CREATE INDEX idx_traffic_reports_event_node_observed ON traffic_observation_reports(event_id, node_id, observed_at)`,
				`CREATE INDEX idx_traffic_reports_node_observed ON traffic_observation_reports(node_id, observed_at DESC)`,
			},
		},
		{
			table: "traffic_observations",
			teardown: []string{
				`ALTER TABLE traffic_observations RENAME TO tobs_old`,
				`ALTER TABLE tobs_old DROP CONSTRAINT IF EXISTS traffic_observations_pkey`,
				`DROP INDEX IF EXISTS idx_traffic_obs_history`,
				`DROP INDEX IF EXISTS idx_traffic_obs_node_observed`,
				`DROP INDEX IF EXISTS idx_traffic_obs_report`,
			},
			body: `CREATE TABLE traffic_observations (
			id BIGINT GENERATED ALWAYS AS IDENTITY,
			report_row_id BIGINT NOT NULL,
			node_id TEXT NOT NULL,
			event_id TEXT NOT NULL,
			collected_at BIGINT NOT NULL,
			inbound_tag TEXT NOT NULL,
			kind TEXT NOT NULL CHECK (kind IN ('reality','hysteria2','other')),
			observed_at BIGINT NOT NULL,
			availability TEXT NOT NULL CHECK (availability IN ('ok','partial','unavailable')),
			quality TEXT NOT NULL CHECK (quality IN ('lower_bound','partial','unavailable')),
			uplink_observed_lower_bound_bytes BIGINT CHECK (uplink_observed_lower_bound_bytes IS NULL OR uplink_observed_lower_bound_bytes BETWEEN 0 AND 9007199254740991),
			downlink_observed_lower_bound_bytes BIGINT CHECK (downlink_observed_lower_bound_bytes IS NULL OR downlink_observed_lower_bound_bytes BETWEEN 0 AND 9007199254740991),
			uplink_observed_rate_bps DOUBLE PRECISION CHECK (uplink_observed_rate_bps IS NULL OR (uplink_observed_rate_bps >= 0 AND uplink_observed_rate_bps <= 1000000000000)),
			downlink_observed_rate_bps DOUBLE PRECISION CHECK (downlink_observed_rate_bps IS NULL OR (downlink_observed_rate_bps >= 0 AND downlink_observed_rate_bps <= 1000000000000)),
			active_connections BIGINT NOT NULL CHECK (active_connections BETWEEN 0 AND 1000000),
			PRIMARY KEY (id, collected_at)
		) PARTITION BY RANGE (collected_at)`,
			copy: `INSERT INTO traffic_observations (id,report_row_id,node_id,event_id,collected_at,inbound_tag,kind,observed_at,availability,quality,uplink_observed_lower_bound_bytes,downlink_observed_lower_bound_bytes,uplink_observed_rate_bps,downlink_observed_rate_bps,active_connections)
				OVERRIDING SYSTEM VALUE
				SELECT id,report_row_id,node_id,event_id,collected_at,inbound_tag,kind,observed_at,availability,quality,uplink_observed_lower_bound_bytes,downlink_observed_lower_bound_bytes,uplink_observed_rate_bps,downlink_observed_rate_bps,active_connections FROM tobs_old`,
			sequence: `SELECT setval(pg_get_serial_sequence('traffic_observations','id'), COALESCE((SELECT max(id) FROM traffic_observations),0)+1, false)`,
			indexes: []string{
				`DROP TABLE tobs_old`,
				`CREATE INDEX idx_traffic_obs_history ON traffic_observations(event_id, node_id, inbound_tag, observed_at)`,
				`CREATE INDEX idx_traffic_obs_node_observed ON traffic_observations(node_id, observed_at DESC)`,
				`CREATE INDEX idx_traffic_obs_report ON traffic_observations(report_row_id)`,
			},
		},
	}
}

// partitionMonthsToCreate is the union of the coverage window and every month that
// already holds rows, so an upgrade never fails on historic data.
func (s *Store) partitionMonthsToCreate(ctx context.Context, now time.Time) ([]time.Time, error) {
	seen := map[int64]bool{}
	var months []time.Time
	add := func(m time.Time) {
		m = utcMonthStart(m)
		if seen[m.Unix()] {
			return
		}
		seen[m.Unix()] = true
		months = append(months, m)
	}
	for _, m := range PartitionMonths(now) {
		add(m)
	}
	for _, t := range partitionedTables {
		var lo, hi *int64
		// The tables exist at version 1; if one somehow does not, skip it rather
		// than failing the migration on a database that is already damaged.
		//
		// The column check is not cosmetic: `traffic_observations` is partitioned
		// by observed_at in the base schema and has no collected_at, so querying
		// it unconditionally wrote `ERROR: column "collected_at" does not exist`
		// into the PostgreSQL log on every Center start (caught by the Checkpoint C
		// qualification). The month coverage it would contribute is already
		// covered by PartitionMonths(now) for that table.
		var hasCollectedAt bool
		if err := s.db.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.columns `+
				`WHERE table_schema = current_schema() AND table_name = $1 `+
				`AND column_name = 'collected_at')`, t.Name).Scan(&hasCollectedAt); err != nil || !hasCollectedAt {
			continue
		}
		if err := s.db.QueryRowContext(ctx,
			fmt.Sprintf(`SELECT min(collected_at), max(collected_at) FROM %s`, t.Name)).Scan(&lo, &hi); err != nil {
			continue
		}
		if lo == nil || hi == nil {
			continue
		}
		start := utcMonthStart(time.Unix(*lo, 0).UTC())
		end := utcMonthStart(time.Unix(*hi, 0).UTC())
		for m := start; !m.After(end); m = addMonths(m, 1) {
			add(m)
		}
	}
	sortMonths(months)
	return months, nil
}

func sortMonths(months []time.Time) {
	for i := 1; i < len(months); i++ {
		for j := i; j > 0 && months[j].Before(months[j-1]); j-- {
			months[j], months[j-1] = months[j-1], months[j]
		}
	}
}

// trafficHistoryViewSQL is the view from the version-1 schema, unchanged. It is
// recreated after the traffic tables are rebuilt because DROP TABLE would otherwise
// be blocked by the dependency.
const trafficHistoryViewSQL = `CREATE VIEW traffic_history_view AS
			SELECT r.event_id AS event_id, o.node_id AS node_id,
			       o.inbound_tag AS inbound_tag, o.kind AS kind,
			       o.observed_at AS observed_at, r.collected_at AS collected_at,
			       r.availability AS availability, r.freshness AS freshness,
			       o.quality AS quality, r.source_epoch AS source_epoch,
			       r.sequence AS sequence, r.counter_scope AS counter_scope,
			       r.exactness AS exactness, o.active_connections AS active_connections,
			       o.uplink_observed_lower_bound_bytes AS uplink_observed_lower_bound_bytes,
			       o.downlink_observed_lower_bound_bytes AS downlink_observed_lower_bound_bytes,
			       o.uplink_observed_rate_bps AS uplink_observed_rate_bps,
			       o.downlink_observed_rate_bps AS downlink_observed_rate_bps,
			       r.rate_window_seconds AS rate_window_seconds,
			       o.observed_at AS history_observed_at
			FROM traffic_observations o
			JOIN traffic_observation_reports r ON r.report_row_id = o.report_row_id
			UNION ALL
			SELECT b.event_id, b.node_id, b.inbound_tag, b.kind, b.observed_at,
			       b.collected_at, b.availability, b.freshness, b.quality,
			       b.source_epoch, b.sequence, 'observation_epoch', 'lower_bound',
			       b.active_connections, b.uplink_observed_lower_bound_bytes,
			       b.downlink_observed_lower_bound_bytes,
			       b.uplink_observed_rate_bps, b.downlink_observed_rate_bps,
			       NULL, b.observed_at
			FROM traffic_observation_buckets b
			WHERE NOT EXISTS (
				SELECT 1 FROM traffic_observations o2
				JOIN traffic_observation_reports r2 ON r2.report_row_id = o2.report_row_id
				WHERE o2.node_id=b.node_id AND o2.event_id=b.event_id
				  AND o2.inbound_tag=b.inbound_tag AND o2.kind=b.kind
				  AND r2.source_epoch=b.source_epoch
				  AND (o2.observed_at/900)*900 = b.bucket_start
				  AND (o2.uplink_observed_lower_bound_bytes IS NOT NULL
				       OR o2.downlink_observed_lower_bound_bytes IS NOT NULL
				       OR o2.uplink_observed_rate_bps IS NOT NULL
				       OR o2.downlink_observed_rate_bps IS NOT NULL))`
