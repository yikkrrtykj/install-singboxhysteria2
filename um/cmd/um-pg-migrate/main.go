//go:build linux || windows || darwin

// Command um-pg-migrate performs the offline SQLite v17 -> PostgreSQL Center
// migration required by UM-E E0.
//
// Contract (docs/um/um-127/14-postgresql-migration-and-acceptance-matrix.md):
//   - the SQLite source is opened READ-ONLY and is never modified;
//   - the destination must be an EMPTY PostgreSQL Center schema;
//   - every table is copied in foreign-key order inside bounded batches;
//   - a canonical per-table verification runs after the copy and the run only
//     succeeds when every row/value digest matches;
//   - dry-run reports the plan and the row counts without writing;
//   - the tool is idempotent-safe: if it fails mid-way it refuses to resume into
//     a partially populated destination unless --resume is passed explicitly;
//   - a migration receipt (JSON) records source identity, digests and counts.
//
// It never starts dual-write: after a successful migration the operator stops
// the old Center and starts the new one on PostgreSQL.
package main

import (
	"flag"
	"log"
	"os"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/pgmigrate"
)

// migrationTable describes one copied table.
type migrationTable struct {
	name string
	// columns is the ordered column list; it is derived at runtime from the
	// source schema so a future SQLite column cannot be silently skipped, but
	// included here for the receipt.
	columns []string
	// digestColumns is the subset used for canonical content digests. Binary and
	// JSON payload columns are included as raw bytes so nothing is normalised.
	digestColumns []string
}

// tableOrder is the FK-safe copy order. Global dedupe/identity tables come after
// nodes because they reference node_id.
var tableOrder = []string{
	"nodes",
	"node_keys",
	"key_rotations",
	"enroll_tokens",
	"node_boot",
	"boot_registry",
	"seq_dedupe",
	"nonce_dedupe",
	"report_dedupe",
	"route_mapping_versions",
	"route_mapping_entries",
	"security_ledger",
	"report_activity",
	"node_configs",
	"snapshots",
	"node_latest",
	"report_metrics",
	"report_events",
	"report_event_reports",
	"node_config_history",
	"aliases",
	"admin_audit",
	"event_catalog",
	"retention_runs",
	"retention_state",
	"capacity_state",
	"purge_ops",
	"purge_tombstones",
	"purge_confirmations",
	"event_graveyard",
	"traffic_observation_reports",
	"traffic_observations",
	"traffic_observation_buckets",
	"umc_meta",
	"umc_users",
	"umc_user_event_scopes",
	"umc_preauth",
	"umc_sessions",
	"umc_recovery_codes",
	"umc_totp_counters",
}

// identityColumns lists, per table, the identity/serial column that must be
// preserved across the copy so that foreign keys stay valid.
var identityColumns = map[string]string{
	"snapshots":                   "id",
	"traffic_observation_reports": "report_row_id",
	"traffic_observations":        "id",
	"traffic_observation_buckets": "id",
	"report_events":               "report_row_id",
	"admin_audit":                 "id",
	"security_ledger":             "seq",
	"retention_runs":              "id",
	"node_config_history":         "id",
}

func main() {
	var (
		source = flag.String("source", "", "SQLite center database (read-only source; required)")
		dest   = flag.String("dest", "",
			"PostgreSQL DSN for an EMPTY Center database (required). It must be the schema "+
				"OWNER (umc_migrator), not the serving role: E6.1 gives umc_runtime no write "+
				"privilege on umc_users, purge_* or event_catalog, so a copy run as the serving "+
				"role would fail part-way through")
		receiptPath = flag.String("receipt", "", "path to write the migration receipt JSON")
		receiptIn   = flag.String("verify-receipt", "", "re-verify an existing destination against a receipt without copying")
		batch       = flag.Int("batch", 5000, "rows per insert batch")
		dryRun      = flag.Bool("dry-run", false, "report the plan and row counts without writing")
		resume      = flag.Bool("resume", false, "allow copying into a destination that already has rows")
		sampleRows  = flag.Int("sample-rows", 200, "rows per table used for the canonical digest sample (0 = all)")
	)
	flag.Parse()
	log.SetFlags(0)
	if *source == "" || (*dest == "" && *receiptIn == "") {
		flag.Usage()
		os.Exit(2)
	}
	if err := pgmigrate.Run(*source, *dest, *receiptPath, *receiptIn, *batch, *dryRun, *resume, *sampleRows); err != nil {
		log.Printf("um-pg-migrate: %v", err)
		os.Exit(1)
	}
}
