# UM-E — PostgreSQL time partitioning: what was built and what it proves

Normative source: `docs/um/um-127/11-postgresql-architecture-adr.md` §12 (what is
partitioned, the global-identity rule, the lifecycle) and §13 (the policy-B drop
guard). Owner Decision B of 2026-12-03 moved this from "optional optimisation" to
required work for this round.

This page records the implementation and the gates. Where it disagrees with
`acceptance-matrix.md`, the matrix wins.

## 1. Shape

Six tables are range-partitioned by `collected_at`, monthly, in UTC:

`snapshots` · `report_metrics` · `report_event_reports` · `report_events` ·
`traffic_observation_reports` · `traffic_observations`

`admin_audit` is **not** partitioned. ADR §12.1 makes it optional, its measured
size does not justify it, and putting an audit table into the drop path is the
opposite of what E6.1 wants.

Partition naming is deterministic (`<table>_p<YYYYMM>`) so the drop guard can
enumerate the catalog without guessing.

### Why a migration and not a new version-1 schema

Version 1 of the PostgreSQL schema is generated from the SQLite v17 dump and is
the shape an already-deployed Center has. Making version 1 partitioned would give
fresh databases a layout that **no upgrade path ever exercises**, so the
partitioned end state would be untested in the only configuration that matters.
Migration 2 converts both a fresh database and a populated one through the same
statements.

## 2. What the migration does, and why each step is unavoidable

| Step | Why |
| --- | --- |
| Drop `node_latest.snapshot_id`, `traffic_observation_reports.snapshot_id`, `traffic_observations.report_row_id` FKs | A partitioned table has no unique constraint on `id` alone, so there is no valid FK target. ADR §12.2 consequence 2 requires the downgrade to be **recorded**, not hidden; `14` §3.3 already lists it. |
| Add `collected_at` to `traffic_observations` | It is the only one of the six without the partition key. The value is the parent report's `collected_at`, denormalised. An orphan child (no parent report) **aborts the migration** rather than being given an invented key. |
| Rebuild each table with a composite PK including `collected_at` | PostgreSQL requires the partition key in every unique constraint on a partitioned table. |
| Copy with `OVERRIDING SYSTEM VALUE`, then `setval` | Identity values must survive: `node_latest` and `traffic_observation_reports` now reference them **by value**, with no FK to catch a renumbering. |
| Recreate `traffic_history_view` | It selects from both traffic tables, so `DROP TABLE` fails until it is dropped and recreated. |
| Create partitions for the coverage window **and** every month already holding rows | An upgrade of a database with history older than the retention horizon must not fail with "no partition found". |

## 3. Global identity (ADR §12.2) — the part that must not weaken

Partitioning removes the `(node_id, report_id)` unique constraint from the four
payload tables, because a partitioned unique index must include the partition key.

- The enforcement point is the **non-partitioned** `report_dedupe` row, inserted
  **before** any payload write in the same transaction. A duplicate is rejected
  before a payload row exists.
- The partition-local `UNIQUE (node_id, report_id, collected_at)` that now exists
  on `snapshots` and `traffic_observation_reports` catches a replay of the *same*
  report (a replay carries the same `collected_at`). It is a second line of
  defence, **not** the identity.
- `TestPartitionGlobalIdentitySurvivesMonthBoundary` proves a reused `report_id`
  in a different month is still refused, and asserts that no partition-local unique
  index on `(node_id, report_id)` exists — so a future migration cannot quietly
  reintroduce one and call it global identity.
- `report_events` keeps `UNIQUE (node_id, report_id, event_id_json, collected_at)`.
  The pre-existing recorded gap in `14` §3.3a (per-event de-duplication inside a
  replayed events report has no database constraint) is **unchanged** by this
  work; partitioning neither widened nor closed it.

## 4. Lifecycle

| Concern | Implementation |
| --- | --- |
| Creation ahead of need | `um-pg-maintain -create` materialises the coverage window: active 30 d + archive tail 30 d + 1 month slack behind, 2 months ahead. |
| Missing partition | **Fails closed.** No `DEFAULT` partition exists, so an insert for an uncovered month raises SQLSTATE 23514 and the report is rejected. It is never absorbed somewhere unexpected. |
| Detection | `um-pg-maintain -report` compares the expected deterministic names against the real catalog and prints the missing months as an alarm. |
| DDL ownership | Creation and drop are **migrator-only**. The serving runtime has no DDL rights, so it cannot create a partition for a row it wants to store and cannot drop a month of history. This is what makes "missing partition is an alarm" enforceable rather than aspirational. |
| Pruning | `TestPartitionPruning` asserts the plan names exactly the one expected leaf and no neighbour. |
| Indexes | Created on the partitioned parent so every leaf inherits them; `TestPartitionCatalogShape` asserts **no invalid index** exists in the schema. |
| Retention | Row-level bounded deletes stay as they were. A whole-partition drop is an **additional** path taken only when the §13.2 guard passes. |

### The §13.2 drop guard

A partition may be dropped only when **all** of these hold:

1. no row at or after the retention cutoff (`NOT EXISTS … collected_at >= cutoff`);
2. no row belonging to an event still inside its `T+30 d` archive tail (policy B;
   under policy A the check is computed and logged but does not block, because
   blocking under A would make A stricter than the frozen policy);
3. no `purge_ops` row in `purging|mapping|finalizing` for an event with rows here.

A drop writes **both** an `admin_audit` row and a `retention_runs` row naming the
partition and its row count. A drop without those records is a defect.

`TestPartitionDropGuard` exercises each test independently — including moving the
cutoff *inside* the partition, because an old partition can never fail the real
cutoff and testing only the real cutoff would be a vacuous assertion.

## 5. The defect this work found in existing code

The bounded delete used by retention and purge was:

```sql
DELETE FROM t WHERE ctid IN (SELECT ctid FROM t WHERE … ORDER BY ctid LIMIT n)
```

On an unpartitioned table that is correct. On a partitioned table it is **wrong**:
`ctid` is unique only within one physical relation, and every partition has a row
at `(0,1)`. The statement therefore deleted rows in *every* partition that shared
the target ctid — it removed fresh rows while aiming at expired ones.

Two retention tests caught it (`active event A rows=0, want 1` and `traffic
reports after active retention = 0, want 1`). The fix pairs the page address with
`tableoid`:

```sql
DELETE FROM t USING (SELECT tableoid, ctid FROM t WHERE … ORDER BY tableoid, ctid LIMIT n) s
 WHERE t.tableoid = s.tableoid AND t.ctid = s.ctid
```

This is recorded because it is exactly the class of failure the gate exists for: a
database that runs, and quietly destroys the wrong rows.

## 6. Gates and their evidence

All on PostgreSQL 17.8, against the real catalog.

| Gate | Test | Status |
| --- | --- | --- |
| Six relations are range-partitioned with leaves, no invalid index, no DEFAULT partition | `TestPartitionCatalogShape` | PASS |
| Out-of-window insert fails closed and stores nothing | `TestPartitionInsertFailsClosed` | PASS |
| Global identity survives a month boundary; no partition-local identity | `TestPartitionGlobalIdentitySurvivesMonthBoundary` | PASS |
| Drop guard: expiry, archive tail, purge in flight, audit trail | `TestPartitionDropGuard` | PASS |
| Planner prunes to one leaf | `TestPartitionPruning` | PASS |
| The FK-replacement integrity query detects a dangling reference | `TestPartitionIntegrityQueryDetectsDangling` | PASS |
| Existing unpartitioned database upgrades without losing a row or renumbering an id, and partitions are derived from data as well as the clock | `TestPartitionUpgradeFromUnpartitioned` | PASS |
| Retention does not orphan `traffic_observations` now that CASCADE is gone | `TestPartitionRetentionDoesNotOrphanChildren` | PASS |
| Whole store suite on PostgreSQL | `go test ./internal/store` | see matrix |
| Whole store suite on SQLite (oracle) | `go test ./internal/store` | PASS |

## 7. What is deliberately NOT claimed

- **No 24 h soak, no production deployment, no off-host backup** — unchanged
  external gates.
- **`um-pg-maintain -drop` has not been run against a populated production-scale
  database.** It is exercised by `TestPartitionDropGuard` on a real cluster with
  real partitions, which is the strongest evidence available in this environment.
- **The test harness materialises extra partitions** for months that fixtures use
  (a frozen 2023 clock, 2030 boundary epochs, the zero epoch). That is fixture
  setup, not a production widening: production ships the retention-bounded window,
  and the fail-closed gate is asserted against that window, not against the
  fixture anchors.
- **Migration 2 rewrites six tables.** On a populated database it is a full copy;
  the upgrade gate proves correctness on a small dataset, not the wall-clock cost
  at production scale. A maintenance window is required, and the size of that
  window is `UNMEASURED`.
