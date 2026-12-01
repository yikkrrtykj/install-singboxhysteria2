# UM-E — Evidence pack (per-gate run log)

Consolidated record of one full gate run at implementation HEAD
`36948429` (+ this document's commit), on
**PostgreSQL 17.8** (local isolated cluster, `fsync=on`,
`synchronous_commit=on`, `full_page_writes=on`) and on SQLite where the engine is
the oracle.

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
  (`internal/agentintegration` runs on PostgreSQL); real sing-box/Reality traffic and a
  real Windows GUI client are unavailable in this environment.
- **E6 self-monitoring: VERIFIED-IN-ISOLATION** — bounded `/api/v1/system/status`,
  platform-admin only, no secret leakage, quarantine state surfaced.
- **E7 database security: VERIFIED-IN-ISOLATION** — injection surface, `search_path`
  pinning, non-superuser role, no UNLOGGED tables, pool identity, READ COMMITTED,
  literal-safe translator.

## What is NOT covered here

- WAL archiving / PITR: this portable PostgreSQL build ships **no `pg_basebackup`**.
- Off-host backup custody (no remote resource authorised).
- Partitioning, host install/upgrade/rollback drill, 24-hour soak.
- E5 real-client qualification.

## Honest summary

E0 migration, E2 retention, E3 restore protection, E4 load/fault/soak, E6
self-monitoring and E7 database security all have passing gate evidence.
**E1 capacity is a measured FAIL against the frozen 5 GiB basis** and needs an Owner
decision. Because of that FAIL, and because E5/WAL-PITR/24h-soak are NOT-RUN,
**UM-E engineering qualification is not claimed.**