package backup

// The backup manifest's per-table row counts are what the post-restore integrity
// comparison uses (Manifest.Rows). Since PostgreSQL migration 2 the six telemetry
// tables are partitioned PARENTS, and `snapshotShape` filtered `relkind = 'r'` — so
// the manifest silently omitted precisely the tables a restore most needs to check:
// snapshots, report_metrics, report_events, report_event_reports,
// traffic_observation_reports, traffic_observations.
//
// The omission was invisible because every remaining table still matched, so the
// manifest looked complete. This gate asserts the six ARE present, and that leaf
// partitions are NOT, so the parent's rows are counted once rather than once per month.

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestManifestRecordsPartitionedParents(t *testing.T) {
	if os.Getenv("UM_E_BACKUP") != "1" {
		t.Skip("UM_E_BACKUP not set: manifest shape gate NOT-RUN")
	}
	dsn := strings.TrimSpace(os.Getenv("UM_TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("manifest shape gate requires UM_TEST_POSTGRES_DSN")
	}

	_, rows, err := snapshotShape(context.Background(), dsn)
	if err != nil {
		t.Fatalf("snapshot shape: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("manifest recorded no tables at all")
	}

	parents := []string{
		"snapshots", "report_metrics", "report_events",
		"report_event_reports", "traffic_observation_reports", "traffic_observations",
	}
	for _, want := range parents {
		if _, ok := rows[want]; !ok {
			t.Errorf("partitioned parent %q missing from the manifest; only %d table(s) recorded",
				want, len(rows))
		}
	}

	// A leaf in the manifest would double count: `count(*)` on the parent already
	// aggregates every leaf. Leaf names are `<parent>_p<YYYYMM>`.
	for name := range rows {
		if isLeafPartitionName(name) {
			t.Errorf("leaf partition %q leaked into the manifest; its rows are already "+
				"counted through the parent", name)
		}
	}
	t.Logf("manifest records %d logical table(s), including all six partitioned parents", len(rows))
}

// isLeafPartitionName recognises the `_p<YYYYMM>` suffix this schema uses for monthly
// partitions, without assuming which parent it belongs to.
func isLeafPartitionName(name string) bool {
	i := strings.LastIndex(name, "_p")
	if i < 0 || len(name)-i != 8 {
		return false
	}
	for _, r := range name[i+2:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
