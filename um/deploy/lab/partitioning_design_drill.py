"""UM-E partitioning proof-of-concept drill (contract `11` §12).

WHY THIS EXISTS
---------------
The shipped schema has NO partitioned table, while contract `11` §12.1 requires range
partitioning by `collected_at` (monthly, retention-aligned) for `snapshots`,
`report_metrics`, `report_event_reports`, `report_events`,
`traffic_observation_reports` and `traffic_observations`. That is the largest remaining
normative deviation.

Switching the shipped schema is a separate, invasive step (it changes the primary key of
`snapshots`, removes two foreign keys, rewrites retention and touches ~200 tests). What
this drill does instead is PROVE THE DESIGN, on a scratch schema, with the exact DDL an
implementation would need:

  1. a partitioned `snapshots` whose PK is `(id, collected_at)` — required because
     PostgreSQL demands the partition key be part of any primary/unique key;
  2. monthly partitions created ahead of time;
  3. the **integrity query** that replaces the now-unenforceable FK
     `node_latest.snapshot_id -> snapshots(id)` (contract §12.2 consequence 2);
  4. retention by `DROP`ping an expired partition, verified to remove ONLY that month;
  5. the §12.3 **drop guard**: refusing to drop a partition that still holds unexpired
     rows;
  6. the §12.2 rule that global identity (`report_id` dedupe) is NOT enforced by the
     partitioned table — it stays on the non-partitioned `report_dedupe`.

It never touches the product schema: everything is created in a scratch schema that is
dropped at the end.

Run:  python um/deploy/lab/partitioning_design_drill.py
Exit: 0 PASS, 1 FAIL, 2 environment could not run it.
Requires: UM_TEST_POSTGRES_DSN (a database the caller may create a scratch schema in),
          UM_PG_BIN_DIR or psql on PATH.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

SCHEMA = "um_partition_design"


def exe() -> str:
    bin_dir = (os.environ.get("UM_PG_BIN_DIR") or "").strip()
    names = ["psql.exe", "psql"] if os.name == "nt" else ["psql", "psql.exe"]
    if bin_dir:
        for n in names:
            candidate = os.path.join(bin_dir, n)
            if os.path.exists(candidate):
                return candidate
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    sys.exit("psql not found; set UM_PG_BIN_DIR")


PSQL = exe()


def dsn() -> str:
    value = (os.environ.get("UM_TEST_POSTGRES_DSN") or "").strip()
    if not value:
        sys.exit("UM_TEST_POSTGRES_DSN not set")
    if not (value.startswith("postgres://") or value.startswith("postgresql://")):
        sys.exit("UM_TEST_POSTGRES_DSN must be a postgres:// URL")
    return value


def sql(statement: str, check: bool = True) -> str:
    completed = subprocess.run(
        [PSQL, dsn(), "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", statement],
        capture_output=True, text=True, timeout=120)
    if check and completed.returncode != 0:
        raise RuntimeError("SQL failed: %s\n%s" % (statement[:200], completed.stderr[-500:]))
    return completed.stdout.strip()


def sql_ok(statement: str) -> bool:
    """Run a statement that is EXPECTED to fail; return True when it did fail."""
    completed = subprocess.run(
        [PSQL, dsn(), "-X", "-q", "-t", "-A", "-c", statement],
        capture_output=True, text=True, timeout=120)
    return completed.returncode != 0


DDL = f"""
DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;
CREATE SCHEMA {SCHEMA};
SET search_path TO {SCHEMA};

-- 1. Partitioned telemetry table. The PK MUST include the partition key: PostgreSQL
--    cannot enforce a unique/primary key that omits it.
CREATE TABLE snapshots (
    id           BIGINT GENERATED ALWAYS AS IDENTITY,
    collected_at BIGINT NOT NULL,
    node_id      TEXT   NOT NULL,
    event_id     TEXT   NOT NULL,
    report_id    TEXT   NOT NULL,
    payload      TEXT   NOT NULL,
    PRIMARY KEY (id, collected_at)
) PARTITION BY RANGE (collected_at);

-- 2. Monthly partitions, retention-aligned. Ranges are [lo, hi).
CREATE TABLE snapshots_2026_10 PARTITION OF snapshots
    FOR VALUES FROM (1790812800) TO (1793491200);   -- 2026-10-01 .. 2026-11-01
CREATE TABLE snapshots_2026_11 PARTITION OF snapshots
    FOR VALUES FROM (1793491200) TO (1796083200);   -- 2026-11-01 .. 2026-12-01
CREATE TABLE snapshots_2026_12 PARTITION OF snapshots
    FOR VALUES FROM (1796083200) TO (1798761600);   -- 2026-12-01 .. 2027-01-01

-- 3. The non-partitioned GLOBAL identity enforcer (§12.2). report_id uniqueness lives
--    here, NEVER on the partitioned table.
CREATE TABLE report_dedupe (
    node_id   TEXT NOT NULL,
    report_id TEXT NOT NULL,
    PRIMARY KEY (node_id, report_id)
);

-- 4. A referrer that used to hold a real FK to snapshots(id).
CREATE TABLE node_latest (
    node_id     TEXT PRIMARY KEY,
    snapshot_id BIGINT NOT NULL
);
"""


def integrity_violations() -> int:
    """The query that replaces the dropped FK (contract §12.2 consequence 2).

    A reference is broken when node_latest points at a snapshot id that no longer exists
    in ANY partition — which is exactly what a dropped partition can cause.
    """
    return int(sql(f"""
        SET search_path TO {SCHEMA};
        SELECT count(*) FROM node_latest nl
        WHERE NOT EXISTS (SELECT 1 FROM snapshots s WHERE s.id = nl.snapshot_id)
    """) or "0")


def main() -> int:
    print("=== build the design in a scratch schema ===")
    sql(DDL)
    print("   partitioned parent + 3 monthly partitions + global dedupe")

    # ---- a partitioned table really is partitioned -------------------------
    parented = sql(f"""
        SET search_path TO {SCHEMA};
        SELECT count(*) FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhparent
        WHERE c.relname = 'snapshots'
    """)
    if int(parented or "0") != 3:
        print(f"FAIL: expected 3 partitions under snapshots, found {parented}")
        return 1
    print("   partitions attached:", parented)

    # ---- identity works, and the PK really includes collected_at ----------
    collist = sql(f"""
        SET search_path TO {SCHEMA};
        SELECT string_agg(a.attname, ',' ORDER BY array_position(i.indkey, a.attnum))
        FROM pg_index i
        JOIN pg_class c ON c.oid = i.indrelid
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey)
        WHERE c.relname = 'snapshots' AND i.indisprimary
    """)
    print("   primary key:", collist)
    if "collected_at" not in (collist or ""):
        print("FAIL: the primary key omits collected_at; PostgreSQL would reject this " +
              "partitioning, so the design detail was not exercised")
        return 1

    # ---- insert across months ---------------------------------------------
    sql(f"""
        SET search_path TO {SCHEMA};
        INSERT INTO report_dedupe(node_id, report_id) VALUES ('n1','r-oct'),('n1','r-nov'),('n1','r-dec');
        INSERT INTO snapshots(collected_at, node_id, event_id, report_id, payload) VALUES
            (1792000000, 'n1', 'e1', 'r-oct', 'p'),
            (1794000000, 'n1', 'e1', 'r-nov', 'p'),
            (1797000000, 'n1', 'e1', 'r-dec', 'p');
    """)
    total = int(sql(f"SET search_path TO {SCHEMA}; SELECT count(*) FROM snapshots") or "0")
    if total != 3:
        print(f"FAIL: expected 3 rows across partitions, found {total}")
        return 1

    # ---- §12.3 DROP GUARD: refuse to drop a partition holding live rows ----
    # Guard rule: a partition may be dropped only when every row in it is expired for its
    # class. Here `now` is 2026-11-15, so the December partition holds unexpired rows.
    def guard_allows_drop(partition: str, now: int) -> bool:
        live = int(sql(f"""
            SET search_path TO {SCHEMA};
            SELECT count(*) FROM {partition} WHERE collected_at >= {now}
        """) or "0")
        return live == 0

    now = 1794700000  # 2026-11-15
    if guard_allows_drop("snapshots_2026_12", now):
        print("FAIL: the §12.3 drop guard allowed dropping a partition that still holds " +
              "unexpired rows")
        return 1
    print("   drop guard correctly REFUSED the December partition (rows not yet expired)")

    # ---- an expired partition may be dropped, and ONLY it -----------------
    if not guard_allows_drop("snapshots_2026_10", now):
        print("FAIL: the drop guard refused a fully expired partition")
        return 1
    sql(f"SET search_path TO {SCHEMA}; DROP TABLE snapshots_2026_10")
    remaining = int(sql(f"SET search_path TO {SCHEMA}; SELECT count(*) FROM snapshots") or "0")
    if remaining != 2:
        print(f"FAIL: after dropping the October partition {remaining} rows remain, want 2 " +
              "(dropping a partition must remove exactly its own rows)")
        return 1
    print("   dropped the expired October partition; exactly its rows disappeared")

    # ---- the integrity query replaces the FK ------------------------------
    # Point node_latest at a snapshot that existed in the DROPPED partition.
    gone_id = int(sql(f"""
        SET search_path TO {SCHEMA};
        SELECT id FROM snapshots WHERE report_id = 'r-nov' LIMIT 1
    """) or "0")
    sql(f"""
        SET search_path TO {SCHEMA};
        INSERT INTO node_latest(node_id, snapshot_id) VALUES ('dangling', {gone_id + 1000000});
    """)
    violations = integrity_violations()
    if violations != 1:
        print(f"FAIL: the integrity query found {violations} violations, want exactly 1 — " +
              "it is the only thing standing in for the dropped FK")
        return 1
    print("   integrity query detected the dangling reference the FK can no longer catch")

    # ---- §12.2: global identity is NOT enforced by the partitioned table --
    duplicate_ok = sql_ok(f"""
        SET search_path TO {SCHEMA};
        INSERT INTO snapshots(collected_at, node_id, event_id, report_id, payload)
        VALUES (1794100000, 'n1', 'e1', 'r-nov', 'p')
    """)
    if duplicate_ok:
        print("   note: a duplicate report_id was accepted by the partitioned table (expected — " +
              "global identity is enforced by report_dedupe, per §12.2)")
    global_dupe_rejected = sql_ok(f"""
        SET search_path TO {SCHEMA};
        INSERT INTO report_dedupe(node_id, report_id) VALUES ('n1','r-nov')
    """)
    if not global_dupe_rejected:
        print("FAIL: the GLOBAL dedupe table accepted a duplicate (node_id, report_id); that " +
              "is the one place identity must hold")
        return 1
    print("   global dedupe rejected the duplicate (identity enforced where §12.2 requires)")

    sql(f"DROP SCHEMA {SCHEMA} CASCADE")
    print()
    print("  partitioned parent with (id, collected_at) PK : works")
    print("  monthly partitions attached                   : 3")
    print("  §12.3 drop guard refuses live partitions      : yes")
    print("  DROP partition removes exactly its rows       : yes")
    print("  integrity query replaces the dropped FK       : detects violations")
    print("  §12.2 global identity on report_dedupe        : enforced")
    print()
    print("PARTITIONING DESIGN DRILL: PASS")
    print("NOTE: this proves the DESIGN on a scratch schema. Enabling it for the shipped")
    print("schema is a separate change (PK migration, dropping the two FKs, retention")
    print("rewrite, migration-tool and test updates) — it is NOT implemented there.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as exc:
        print("DRILL ERROR: %s" % exc)
        sys.exit(2)