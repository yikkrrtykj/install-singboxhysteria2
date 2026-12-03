// Command um-pg-maintain runs the partition lifecycle for a Center database.
//
// It is the ONLY component that performs partition DDL, and it must run as the
// MIGRATOR role. The serving runtime deliberately has no DDL rights (E6.1), so it
// cannot create a partition for a row it wants to store and cannot drop a month of
// history. That separation is what makes "a missing partition is an alarm, not a
// silent absorb" enforceable rather than aspirational.
//
// Three actions, each independently useful:
//
//	-create   materialise the coverage window (retention horizon + future months)
//	-report   print missing partitions, the integrity query and the drop guard
//	-drop     drop only partitions that pass every policy-B guard, with audit
//
// Nothing runs unless an action is named. A maintenance tool that guesses is a
// maintenance tool that drops a month by accident.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func main() {
	var (
		dsn     = flag.String("dsn", os.Getenv("UM_CENTER_DSN"), "PostgreSQL DSN (default $UM_CENTER_DSN)")
		doCreate = flag.Bool("create", false, "create missing partitions for the coverage window")
		doReport = flag.Bool("report", false, "report missing partitions, integrity and drop guard")
		doDrop   = flag.Bool("drop", false, "drop partitions that pass every policy-B guard")
		policy   = flag.String("policy", "B", "retention policy for the archive-tail guard (A or B)")
		nowFlag  = flag.String("now", "", "override the reference time (RFC3339); for drills only")
		asJSON   = flag.Bool("json", false, "emit machine-readable JSON")
	)
	flag.Parse()

	if strings.TrimSpace(*dsn) == "" {
		fail("no DSN: pass -dsn or set UM_CENTER_DSN")
	}
	if !*doCreate && !*doReport && !*doDrop {
		fail("no action: pass -create, -report or -drop (refusing to guess)")
	}

	now := time.Now()
	if strings.TrimSpace(*nowFlag) != "" {
		parsed, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			fail("parse -now: %v", err)
		}
		now = parsed
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	db, err := sql.Open("pgx", *dsn)
	if err != nil {
		fail("open database: %v", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		fail("connect: %v", err)
	}

	result := map[string]any{"at": now.UTC().Format(time.RFC3339)}

	if *doCreate {
		stmts, err := store.EnsurePartitionStatements(now)
		if err != nil {
			fail("build partition DDL: %v", err)
		}
		created := 0
		for _, stmt := range stmts {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				fail("create partition: %v\n%s", err, stmt)
			}
			created++
		}
		result["create_statements"] = created
	}

	if *doReport || *doDrop {
		missing, err := store.MissingPartitions(ctx, db, now)
		if err != nil {
			fail("detect missing partitions: %v", err)
		}
		result["missing_partitions"] = missing
		dangling, err := store.PartitionIntegrityViolations(ctx, db)
		if err != nil {
			fail("integrity query: %v", err)
		}
		result["dangling_references"] = dangling
	}

	if *doDrop {
		reports, err := store.DropExpiredPartitions(ctx, db, now, *policy)
		if err != nil {
			fail("drop expired partitions: %v", err)
		}
		result["partitions"] = reports
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return
	}

	fmt.Printf("reference time: %s\n", result["at"])
	if v, ok := result["create_statements"]; ok {
		fmt.Printf("created: %v statement(s)\n", v)
	}
	if v, ok := result["missing_partitions"]; ok {
		if list, _ := v.([]store.MissingPartition); len(list) == 0 {
			fmt.Println("missing partitions: none")
		} else {
			fmt.Printf("missing partitions: %d (ALARM — ingest for these months fails closed)\n", len(list))
			for _, m := range list {
				fmt.Printf("  %-32s %s\n", m.Table, m.Month.UTC().Format("2006-01"))
			}
		}
	}
	if v, ok := result["dangling_references"]; ok {
		if list, _ := v.([]store.IntegrityViolation); len(list) == 0 {
			fmt.Println("dangling references: none")
		} else {
			fmt.Printf("dangling references: %d\n", len(list))
			for _, d := range list {
				fmt.Printf("  %-40s owner=%s dangling=%s\n", d.Reference, d.Owner, d.Dangling)
			}
		}
	}
	if v, ok := result["partitions"]; ok {
		list, _ := v.([]store.PartitionDropReport)
		dropped := 0
		for _, r := range list {
			if r.Dropped {
				dropped++
				fmt.Printf("DROPPED %-40s rows=%d\n", r.Partition, r.Rows)
				continue
			}
			if len(r.Reasons) > 0 && !strings.Contains(strings.Join(r.Reasons, " "), "not fully expired") {
				fmt.Printf("kept    %-40s rows=%d reasons=%s\n", r.Partition, r.Rows, strings.Join(r.Reasons, "; "))
			}
		}
		fmt.Printf("dropped: %d partition(s)\n", dropped)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "um-pg-maintain: "+format+"\n", args...)
	os.Exit(1)
}
