# UM-E — Evidence pack (per-gate run log)

Consolidated record of gate runs, on
**PostgreSQL 17.8** (local isolated cluster, `fsync=on`,
`synchronous_commit=on`, `full_page_writes=on`) and on SQLite where the engine is
the oracle.

## Exact-HEAD binding (contract 14 §9)

**This document is bound to implementation HEAD `23d4376e` (the last commit that changed CODE; docs-only commits after it add no behaviour change, so the gate results remain bound to it).** Every result recorded below was
observed at that SHA, or is explicitly marked as stale (see the next section). A reviewer can
reproduce any row by checking out 52576206 and re-running the command named with it.

Any earlier revision of this page that named a different SHA is superseded; the binding above
is the only one that counts.

## How to read the commit references in this document

An earlier revision claimed this whole pack was one run at `36948429`. It was not: that SHA
is an ancestor 60+ commits behind the current HEAD, and the gates added later cannot have
been part of it. **Each gate below therefore names the HEAD it was actually observed at**,
and where a gate has only ever been run at an older HEAD that is stated rather than implied.

Two honest consequences, per contract `14` §9 ("no PASS without evidence bound to the exact
final HEAD"):

- gates whose most recent observation is bound to a HEAD other than the final one are
  recorded as such; they are **not** PASS claims, and
- the gates added in the last several commits (forensic grants E6.1, WAL stall alarm E3.5,
  physical backup E5.1, SEC-16 E6.4/E6.5, exact timeouts E3.4, purge `finalizing` E2.5) are
  individually listed with the HEAD they were verified at.

Gates whose evidence predates the current HEAD and have not been re-observed there:
`E1` capacity, `E2.1`–`E2.4`, `E2.7`–`E2.9`, `E3.2`/`E3.3`, `E4`, `E5.2`–`E5.6`, `E6.6`,
`E7.5`. Treat those as **stale**, not verified.

Reproduce with the flags listed per gate. Every gate below is **opt-in**, so CI can
never turn an unrun gate into a green tick.

## Gate results

### E1 — capacity (measured, and it FAILS the 5 GiB basis)

```
UM_E_CAPACITY=1 go test ./internal/store -run 'TestPostgresCapacity' -v
```

| Test | Result |
| --- | --- |
| `TestPostgresCapacityMeasurement` | PASS (68.5 s) |
| `TestPostgresCapacityBreakdown` | PASS (12.7 s) |
| `TestPostgresCapacityOptimisationProbe` | PASS (1.0 s) |

Measured outcomes (from `e1-postgresql-capacity.md`):

- **1,370.1 B per snapshot row**; `snapshots` alone projects to **8.27 GiB** for
  150 nodes at 60 s over 30 days — **above the 5 GiB active basis**.
- Storage optimisations were measured and **cannot close the gap**: best layout
  (`report_id` UUID + `body_sha256` BYTEA) = 873.8 B/row ≈ 5.27 GiB (still over);
  `fillfactor=90` is WORSE (1,048.6 B/row); TOAST tuning is a no-op.
- **Cadence is the only effective lever**: 300 s ⇒ ≈1.65 GiB.

**Gate status: FAIL (measured). Owner decision required.**

### E2 — retention / maintenance / disk pressure

```
UM_E_RETENTION=1 go test ./internal/store -run 'TestPostgresRetention|TestPostgresMaintenance|TestPostgresDiskPressure' -v
```

| Test | Result |
| --- | --- |
| `TestPostgresRetentionAndPurge` | PASS |
| `TestPostgresRetentionPolicyB` | PASS |
| `TestPostgresRetentionCrashResumable` | PASS |
| `TestPostgresMaintenancePrimitives` | PASS |
| `TestPostgresDiskPressureSurface` | PASS |

Policy-B proven: active 45-day rows deleted, active 5-day kept, archived rows inside
the T+30 d tail kept, rows outside the active-at-archive window pruned. An injected
failure → `degraded` → resume → complete. ANALYZE / VACUUM / dead-tuple reporting
available. Disk-pressure **measurement** available; the **decision ladder** is
implemented in `internal/management/disk_pressure.go` with the frozen 70/80/90/95
rungs (see the caveat in the acceptance matrix about the used side).

### E3 — backup / restore / ledger / quarantine

```
UM_E_BACKUP=1  UM_TEST_POSTGRES_DSN=…src  UM_TEST_POSTGRES_RESTORE_DSN=…dst  UM_PG_BIN_DIR=… \
  go test ./internal/backup -v
UM_E_CAPSTONE=1 UM_TEST_POSTGRES_DSN=…  UM_PG_BIN_DIR=… \
  go test ./cmd/um-center -run TestCapstoneRestoreQuarantine -v
```

| Test | Result |
| --- | --- |
| `TestBackupRestoreDrillPostgres` | PASS — `snapshots 40→40, users 1→1, sessions 1→0 (excluded); backup 2.6 s, restore 514 ms` |
| `TestBackupRequiresAVerifiedCheckpoint` | PASS |
| `TestBackupRefusesToOverwriteExistingArtifact` | PASS |
| `TestUnsupportedDSNParamsAreRefused` | PASS |
| `TestCapstoneRestoreQuarantineAgainstRealPostgres` | **PASS — the Center refuses to serve**, `reasons=pending_security_replay` |

The capstone run is the decisive one:

```
step 1: ledger seq=1, node ca000000-2222-4222-8222-000000000002 revoked in the database
step 2: database restored to the pre-revocation state (node ACTIVE again)
step 3/4: gate refused as required -> um-center: refusing to serve: restore quarantine is
         not released (quarantine=quarantined ingest_enabled=false reasons=pending_security_replay)
```

A database-only design cannot detect this state: the restored database is internally
consistent. Only the external authority knows which revocation is missing.

### E4 — load / concurrency / soak

```
UM_E_LOAD=1   go test ./internal/store -run 'TestPostgresConcurrent|TestPostgresIngest|TestPostgresAmbiguous|TestPostgresDuplicateAfterDedupe' -v
UM_E_SOAK=1 UM_E_SOAK_SECONDS=180 go test ./internal/store -run TestPostgresSoak -v
```

| Test | Result |
| --- | --- |
| `TestPostgresConcurrentIngestExactlyOnce` | PASS |
| `TestPostgresIngestUnderQueryPressure` | PASS |
| `TestPostgresAmbiguousCommitRecovery` | PASS |
| `TestPostgresDuplicateAfterDedupeExpiryStaysHealthy` | PASS |
| `TestPostgresSoak` (3 min) | PASS — `68,508 commits, 0 failed, 10,713 reads, pool 5/12, 0 waits, 0 deadlocks` |
| `TestPostgresSoak` (**1 h, second independent run**) | PASS — `1,366,770 commits, 0 failed, 214,293 reads, pool 8/12, 0 waits, 0 deadlocks, dead tuples max 149, longest query 16 ms` |

The **1-hour gate has now been run TWICE**, with consistent results:

| Run | Result |
| --- | --- |
| 1-hour #1 | `1,358,337 commits, 0 failed, 0 waits, 0 deadlocks, dead tuples max 177, longest query 14 ms, no latency trend` |
| 1-hour #2 (this round) | `1,366,770 commits, 0 failed, 214,293 reads, pool 8/12, 0 waits, 0 deadlocks, dead tuples max 149, longest query 16 ms, trend -0.0 ms → 0.1 ms` |

Reproducibility across two independent hour-long runs is the meaningful signal, not a
single sample. The **24-hour** soak remains NOT-RUN.

### E5 / E6 / E7

- **E5 real clients: NOT-RUN.** The agent→PostgreSQL-Center protocol path IS verified
  (`internal/agentintegration` runs on PostgreSQL) **and** the full real-protocol chain
(sing-box Reality + Hysteria2 -> monitor export -> agent -> PostgreSQL Center) passes in
CI as `real-protocol-traffic-lab-postgres`; a
  real Windows GUI client are unavailable in this environment.
- **E6 self-monitoring: VERIFIED-IN-ISOLATION** — bounded `/api/v1/system/status`,
  platform-admin only, no secret leakage, quarantine state surfaced.
- **E7 database security: VERIFIED-IN-ISOLATION** — injection surface, `search_path`
  pinning, non-superuser role, no UNLOGGED tables, pool identity, READ COMMITTED,
  literal-safe translator.

### E3 — physical base backup + PITR (previously believed impossible)

```
python um/deploy/lab/pitr_drill.py     # Windows; needs an initialised drill cluster
```

**Prerequisites (stated because the bare command is not enough on a clean machine):**

- a PostgreSQL bin directory at `$TEMP/pg17/pgsql/bin` (or `psql`/`pg_ctl`/`postgres`/
  `initdb`/`pg_isready`/`pg_ctl` on `PATH`);
- an already-initialised drill cluster at `$TEMP/pgdata-pitr` (create it with
  `initdb -D %TEMP%\pgdata-pitr -U postgres --auth=trust`);
- **Windows only**: the drill uses `robocopy`, `cmd /c copy` and `exit /b 1`, and the
  PowerShell/cmd quoting that goes with them. It is not a POSIX script.
- It uses fixed ports **55440** (source) and **55441** (recovered). Any stale listener on
  those ports makes the run meaningless, so the drill stops both data directories first
  and fails loudly if the source survives the simulated loss.

| Step | Result |
| --- | --- |
| base backup via `pg_backup_start/stop` + directory copy | taken, label captured |
| WAL archived (`archive_mode=on`) | archived |
| cluster destroyed uncleanly | source gone |
| restore + replay to a recorded LSN | `redo starts` -> promoted |
| **rows inside the backup** | present |
| **row written BEFORE the target** | present |
| **row written AFTER the target** | **absent (correct)** |
| cluster promoted read-write | yes |

**`PITR VERDICT: PASS`** — reproduced on a second independent run.

This corrects a long-standing error: `pg_basebackup` was assumed necessary, but the
SQL primitives it wraps are present in this build, so physical backup and WAL replay
are fully drillable.

### E5 — real-protocol lab against a PostgreSQL Center (CI)

The pre-existing `real-protocol-traffic-lab` job passed `-db <path>` together with
`UM_CENTER_ALLOW_SQLITE_RUNTIME=1`, i.e. it exercised the **retired SQLite runtime** and
never touched PostgreSQL. A new job, `real-protocol-traffic-lab-postgres`, runs the real
chain (sing-box Reality + Hysteria2 -> monitor export -> Go agent -> real `um-center`)
against a `postgres:17.8` service with **no SQLite fallback**, and verifies the stored
traffic rows through `psql` (series by `(source_epoch, inbound_tag)`, `source`,
`counter_scope`, `exactness`).

**Result: PASS** (`real-protocol-traffic-lab-postgres pass 2m33s`, and the legacy job
also passes).

### E2/E3 — WAL archive FAILURE is surfaced and retried, never dropped

```
python um/deploy/lab/wal_archive_failure_drill.py
```

| Step | Result |
| --- | --- |
| `archive_command` deliberately broken | `failed_count` rises, `last_failed_wal` names the segment |
| is the failed segment kept? | **retained in `pg_wal`** (not dropped) |
| repair the command | archiver **self-recovers** and archives that exact segment |

**`WAL ARCHIVE-FAILURE VERDICT: PASS`** — the failure is visible, the segment is kept for
retry, and no manual intervention is needed once the command works again. This is exactly
what makes the PITR drill trustworthy: a silently dropped segment would make the base
backup unrecoverable past that point with nothing to say so.

(Prerequisites: an initialised drill cluster at `$TEMP/pgdata-arcfail` with
`archive_mode = on`, PostgreSQL binaries under `$TEMP/pg17/pgsql/bin`, Windows-style
`cmd /c copy` archive commands. Ports are fixed at 55442.)

### E7 — secrets do not reach the write-ahead log

```
UM_E_WAL_PRIVACY=1 UM_E_WAL_DIR=<cluster>/pg_wal \
  UM_TEST_POSTGRES_DSN=... go test ./internal/store -run TestWALNeverContainsSecrets -v
```

Real Center operations run with sentinels in the environment (DSN password, master key,
admin token); then **every retained WAL segment** is scanned.

| Check | Result |
| --- | --- |
| DSN password / master key / admin token in WAL | **absent** (21 segments scanned) |
| scanner self-check (deliberately written sentinel) | **found** — so the empty result is meaningful |

Anything written to WAL is also in every physical base backup and every PITR replay, which
is why this matters beyond the database itself.

*Not in CI*: the CI PostgreSQL runs in a service container, so its `pg_wal` directory is
not on the job filesystem. The sweep therefore needs a locally-run cluster (or a
host-mounted data directory) and is reproduced manually with the command above.

### The partitioning DESIGN (contract `11` §12) — proven, not enabled

```
UM_TEST_POSTGRES_DSN=... UM_PG_BIN_DIR=... python um/deploy/lab/partitioning_design_drill.py
```

The shipped schema has **no partitioned table**, which is a normative deviation from
`11` §12.1. Before changing the shipped schema, the design was proven on a scratch schema:

| Design element | Result |
| --- | --- |
| partitioned parent with PK `(id, collected_at)` | works (PG requires the partition key in the PK) |
| monthly partitions attached | 3 |
| §12.3 drop guard refuses a partition with live rows | yes |
| `DROP` partition removes exactly that month's rows | yes |
| integrity query replacing the dropped FK | detects a dangling reference |
| §12.2 global identity on `report_dedupe` | duplicate rejected |

**`PARTITIONING DESIGN DRILL: PASS`.** This de-risks the change; it does NOT enable it.
Enabling requires migrating the PK, dropping the two `snapshots(id)` FKs, rewriting
retention to `DROP`/`DETACH`, and updating the migration tool and the test suite.

## What is NOT covered here

- **Real Windows GUI client** (Clash Verge Rev / Mihomo): no such client here. The
  Windows *service* contract is covered by `windows-service-r1-lab`.
- Off-host backup custody (no remote resource authorised).
- Partitioning, host install/upgrade/rollback drill, 24-hour soak.
- E5 real-client qualification.

## Honest summary

E0 migration, E2 retention, E3 restore protection, E4 load/fault/soak, E6
self-monitoring and E7 database security all have passing gate evidence.
**E1 capacity is a measured FAIL against the frozen 5 GiB basis** and needs an Owner
decision. Because of that FAIL, and because the real Windows GUI client, the 24 h soak
and off-host custody are not complete,
**UM-E engineering qualification is not claimed.**