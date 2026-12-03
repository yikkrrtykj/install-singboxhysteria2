# UM-E checkpoint — 2026-12-03 (Owner Decision: remaining gates)

Bound to HEAD **`c255ef9e`** on `codex/um-e-postgresql-qualification` (PR #140, still Draft).
This checkpoint covers the round that took the Owner's remaining-gate decision: capacity rebase,
partitioning, E2.6, E5.7, E2 disk enforcement, E6.1.

## Commits in this round (all pushed, fast-forward, no force)

| Commit | What |
| --- | --- |
| `2e62aed0` | real monthly range partitioning for the six telemetry tables; bounded safe retry on the production write paths |
| `7b311bd7` | versioned security-fact identity, executable replay, role/forensic escalation fixes |
| `1dccbf6b` | E2 disk-pressure enforcement; E6.1 receipt-anchored purge guards |
| `328ab71f` | evidence pack for the above, and the partition entry corrected |
| `c255ef9e` | fix: a decided protocol conflict must reach the caller with its outcome |

## Gate state at this checkpoint

| Gate | State | Basis |
| --- | --- | --- |
| **E2.6** production transaction retry | **MET** | `runBoundedWrite` on `ApplyIngest`/`ApplyTransport`; stable `txOperation` identity; `AppendFactOnce`; ambiguous-commit high-water; 7 gates through real entry points with real triggers |
| **E5.7** security-fact replay | **MET (precise facts only)** | versioned `SecurityFactTarget`; v1 refused, not guessed; durable high-water (migration 3); real dump→mutate→restore→quarantine→replay drill; siblings untouched |
| **Partitioning** (Owner Decision B) | **IMPLEMENTED + gated** | migration 2; 6 tables monthly UTC; 8 gates on PG 17.8; 23514 fail-closed; drop guard; `(tableoid, ctid)` defect found and fixed |
| **E2 disk pressure** | **PARTIAL** | emergency rung ENFORCED (9 gates); 80 %/90 % rungs unimplemented, declared deviation (`docs/um-e/disk-pressure.md`) |
| **E6.1 role/forensic** | **PARTIAL — one OPEN exposure** | audit cutoff clamped server-side; forged-`purge_ops` walk refused; **forged-`purge_confirmations` still works** (`docs/um-e/forensic-authorisation.md`) |
| **E1 capacity** | **BASIS AMENDED / NOT MEASURED** | budget is 32 GiB active / 64 GiB combined; no run at the amended shape on the partitioned schema |
| 24 h soak | **NOT PASS** | interrupted by the host at ~19 h; crash recovery PASS; two 1 h runs pass |

## Test evidence at this checkpoint

`internal/store` on PostgreSQL 17.8, run from the package directory:
**171 PASS · 0 FAIL · 47 SKIP.**

The 47 skips are privileged gates that each require their own opt-in flag
(`UM_E_FORENSIC_GRANTS`, `UM_E_BACKUP`, `UM_E_SOAK`, `UM_E_ROLE_DEPLOY`, `UM_E_RETENTION`,
`UM_E_LOAD`, `UM_E_CAPACITY`, …). They were run separately in this round and pass:
9 disk-pressure, 7 E6.1, 19 `internal/recovery`.

Two run-environment facts worth keeping, because both produced *false failures* this round and
neither was a code defect:

1. **Working directory matters.** `TestReviewedHBAPolicyIsStrong` resolves
   `../../deploy/postgres/pg_hba.reviewed.conf` relative to the process CWD. Running a
   prebuilt binary from `/tmp` fails it for a path reason. Run from `um/internal/store`.
2. **Test DSN must be the migrator.** `OpenForTest` creates a private schema per test, so
   `umc_runtime` fails with `42501 permission denied for database`. Use
   `UM_TEST_POSTGRES_DSN=postgres://umc_migrator:…`.

## The one real regression found this round, and what it teaches

The retry wiring swallowed the protocol's decision. `runBoundedWrite` treats an error from the
attempt closure as "retry", and both paths returned a zero `Result` whenever the closure errored.
But a transport/ingest **conflict** is not a failed transaction: nothing committed, the protocol
reached a real outcome, and the node needs that outcome (`stale_boot_generation`,
`boot_identity_conflict`, sequence gap). The node was being told nothing at all.

Caught by the B1 transport conformance suite — three tests that exist precisely to notice a
decision going missing. **"Did not commit" and "decided against you" are different answers**, and
the fix keeps them apart: a decided conflict returns its Result *and* its error; a real failure
still returns no Result.

This is worth recording because it is the shape of error a retry refactor produces: the code is
not wrong about the transaction, it is wrong about *which* errors are decisions.

## What is still genuinely open

1. **E6.1 forged receipt** — needs an Owner decision on an authorisation credential outside the
   database. Not an external-environment item. Options analysed in
   `docs/um-e/forensic-authorisation.md` §2.4.
2. **E2 80 %/90 % rungs** — need an Owner decision on whether lossy coarsening of stored data is
   acceptable.
3. **E1 measurement** at the amended 32/64 GiB shape on the partitioned schema.
4. **24 h soak** — completion belongs to final release acceptance; do not re-run immediately.
5. Genuine external-environment items (Windows GUI client, off-host backup, production host
   deployment/upgrade, Cloudflare/DNS/certificate).

## CI at this checkpoint

39 checks queued/in progress at the time of writing; one job already green
(`linux-singbox-serviceapi-lab`). The final result is recorded separately rather than guessed
here.

## Post-checkpoint: the CI `postgres` failure, and a discarded misdiagnosis

After this checkpoint the `Unified Monitor Go` workflow failed on four consecutive runs, always
on the same job (`postgres (ubuntu-24.04)`) and always on the same step
(`role matrix on a fresh database (E6.1)`), with one failing test:

```
b2_test.go:1106: seed latest: store: insert snapshot:
  ERROR: no partition of relation "snapshots" found for row (SQLSTATE 23514)
--- FAIL: TestB2RetentionRunsBoundedAndLatestFK
```

Every other test in that step passed, including all seven forensic/role-matrix assertions.

**The first diagnosis was wrong, and the wrong fix was written before it was checked.** The
reading was: "the gate builds `um_pub` with `psql -f schema_postgres.sql` and records
`version = 1`, so migrations 2–4 never run and `snapshots` is an ordinary table." Two changes
followed from that: an `ensurePartitionWindow` call added to `pg.go`'s migration path, and a bash
loop in `um-go.yml` that ran `CREATE TABLE … PARTITION OF snapshots` for a 16-month window.

Both were reverted. The diagnosis fails on one observable fact:

```
$ psql -f schema_postgres.sql; INSERT pg_schema_migrations(version) VALUES (1);
$ SELECT relkind FROM pg_class WHERE relname = 'snapshots';
r                                    -- ordinary table, as expected

$ # run any store test against that database, then look again
$ SELECT version FROM pg_schema_migrations ORDER BY 1;   -> 1,2,3,4
$ SELECT relkind FROM pg_class WHERE relname = 'snapshots';
p                                    -- a partitioned parent: migration 2 DID run
$ SELECT count(*) … relkind='r' AND has a pg_inherits row;  -> 30
```

`OpenPostgres` calls `applyPostgresMigrations` on every open, so migration 2–4 always run. The
`23514` error is not evidence that partitioning is absent — **it is only emitted by a partitioned
parent**, so it proves the opposite. The YAML loop would in fact have aborted on its first
statement (`"snapshots" is not partitioned`) had it ever been executed, because it ran before any
store connection existed.

**The real cause is a fixture/window mismatch.** `partitionMonthsToCreate` derives partitions from
the coverage window *around `time.Now()`* (active 30 d + archive tail 30 d ≈ 5 months) plus the
months actually present in the data. A CI database is empty, so it yields exactly those five
months: `2026-09 … 2027-01`. The retention fixtures, however, drive the store with a FROZEN clock
(`now = 1_700_000_000`, i.e. 2023-11) so their arithmetic is reproducible, and they write rows
roughly 40 days before it. Those rows fall in 2023 and have no partition.

The private-schema harness has always handled this — `materializeTestPartitions` creates
partitions for the small set of clocks the fixtures actually use — but **two branches skipped the
call: the `UM_E_TEST_PUBLIC_SCHEMA=1` path in both `OpenForTest` and `OpenForTestAt`.** The public
gate therefore ran the same fixtures against a window that only covers 2026, and failed on a
schema that was in fact correct. The fix is to call `materializeTestPartitions` on those two
branches as well: 23 lines, entirely in the test harness, no product code changed.

This does not make the fail-closed gate vacuous. `TestPartitionInsertFailsClosed` writes at
2049-06, which is outside both the shipped window and every fixture anchor (the latest anchor is
2038-01), so the "a missing partition must refuse the row" assertion is still exercised on a
window that does not contain the row.

The lesson is the same one this round already recorded once: **an error message that names a
missing thing does not establish that the thing is absent.** `23514` names a missing partition
and is produced by the partitioned parent, so the check that would have caught this is one
`SELECT relkind` — cheap, and skipped.

## The same blind spot, twice more: capacity measurement read zero

Clearing the role-matrix step moved the failure to the NEXT step, `capacity measurement,
breakdown and rev-7 traffic (E1)`, where `TestPostgresCapacityBreakdown` failed with:

```
capacity_breakdown_test.go:129: size of snapshots: sql: no rows in result set
```

This is the partitioning change reaching code that asks the catalog about a table, and it is a
more serious defect than the harness one because it is not test-only.

`TableSizes` — production code, in `pg.go` — selected `relkind = 'r'` and called
`pg_total_relation_size`. Since migration 2 the six telemetry tables are partitioned PARENTS:
relkind `'p'`, owning no storage, with every byte in a leaf. A parent therefore matched neither
the filter nor the size. The observable consequence is in the CI log of the step that *passed*:
`snapshots: rows=216000 bytes=0 per_row=0.0 B; 30-day projection … ≈ 0.00 GiB`.

**A capacity measurement that reports 0 GiB for the table it exists to measure is the "show
unavailable as 0" failure this round was explicitly told to avoid.** It is worse than the parse
error, because 0.00 GiB reads as a clean result rather than a broken one.

Two fixes, both keeping the number honest rather than merely making the query return:

1. `TableSizes` now reports each **logical** table: the relation's own storage plus every leaf
   beneath it (via `pg_partition_tree`, so nested partitioning would still sum), folding leaf
   bytes back into the parent so the map keeps one entry per table instead of one per month. It
   still returns 42 entries, matching `expectedCenterTableCount`.
2. `TestPostgresCapacityBreakdown` measures the parent's own storage when it has any and sums
   the leaves when it is a parent, and its per-index detail attributes leaf copies to their
   parent index through `pg_inherits`. The parent's index names are reused on the leaves
   (`snapshots_pkey` → `snapshots_p202609_pkey`), so name-matching would mis-attribute; the
   inheritance link is the only reliable mapping.

Measured after the fix, 20 000 seeded rows on the partitioned schema:

```
snapshots is partitioned: 28 leaf partition(s) hold the bytes
  heap        = 23412736 B (1170.6 B/row)
  indexes(3)  =  5054464 B ( 252.7 B/row)
  TOTAL       = 28467200 B (1423.4 B/row)   -> 8.59 GiB projected at 30 d / 60 s / 150 nodes
  index snapshots_node_id_report_id_collected_at_key  2564096 B
  index idx_snapshots_node_collected                 1605632 B
  index snapshots_pkey                                884736 B
```

The three index figures sum exactly to `indexes(3)`, and the count reported is the number of
distinct **parent** indexes (3), not the 84 leaf copies, so the label means what it says.

**Both defects share one root cause and one missed check.** Partitioning changed what "a table"
means to the catalog, and every query written before it assumes `relkind = 'r'` is a table with
storage. The sweep that would have caught all three is a single grep for `relkind`, which finds
four call sites; two were wrong (one production, one test), one is a diagnostic message that is
already correct, and one (`TestPostgresNoUnloggedDataTables`) is correct because it asks about
persistence, which parents also have.

## Corrected CI state

Two separate CI failures were fixed in this round, both introduced by partitioning and both
found by CI rather than by review:

| Commit | What broke | What fixed it |
| --- | --- | --- |
| `e483524f` | `role matrix on a fresh database (E6.1)`: `TestB2RetentionRunsBoundedAndLatestFK`, SQLSTATE 23514 | `materializeTestPartitions` on both `UM_E_TEST_PUBLIC_SCHEMA=1` harness branches |
| `7f2a15cc` | `capacity measurement, breakdown and rev-7 traffic (E1)`: `TestPostgresCapacityBreakdown` "no rows in result set", plus silent 0-byte capacity figures | `TableSizes` and every capacity measurement now sum leaves; index attribution via `pg_inherits`; a 2 % cross-check between the decomposition and `pg_total_relation_size` |

At HEAD **`7f2a15cc`** all twelve workflow runs on the commit are `success`, including the
`postgres (ubuntu-24.04)` job that had failed four times consecutively:

```
Unified Monitor Go   success   postgres (ubuntu-24.04) 10m29s
UM-LT traffic lab    success   (one flaky `singbox-reset` 30 s timeout on a parallel
                              duplicate run; re-run passed, and the other run of the
                              same commit passed first time — recorded as flaky, not fixed)
p6b2-foundations, UM-C Web, UM-B3, HY2 BBR, monitor-packaging, quality-receiver, shell-tests
                     success
```

The `UM-LT` result is stated precisely because it was not a clean pass on first attempt: the
`real-protocol-traffic-lab-postgres` job timed out once waiting 30 s for post-restart traffic
to be banked, with every prior assertion `ok`. The identical commit produced a success on the
parallel run, and a re-run of the failed job passed. That is a flaky timing assertion in the
lab, not a defect this round introduced, and it is **not** claimed as proven — a lab that can
time out under load is a lab whose PASS is weaker than it looks.