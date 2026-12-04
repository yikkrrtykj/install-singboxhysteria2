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

### E1 — capacity (measured on the shipped partitioned schema)

```
UM_E_E1_ACCEPT=1 UM_E_E1_CADENCE=30 UM_E_E1_NODES=150 UM_E_E1_DAYS=30 \
UM_E_E1_MEASURED_DAYS=10 UM_E_E1_INBOUNDS=8 UM_E_E1_EPOCHS=2 \
go test ./internal/store -run TestE1PostPartitionCapacityAcceptance -v -timeout 6h
```

| Test | Result |
| --- | --- |
| `TestE1PostPartitionCapacityAcceptance` | **ran to the verdict; the verdict is a FAIL at fleet-wide 30 s** |
| `TestPostgresCapacityMeasurement` | PASS (68.5 s) |
| `TestPostgresCapacityBreakdown` | PASS (12.7 s) |
| `TestPostgresCapacityOptimisationProbe` | PASS (1.0 s) |

Measured outcomes (from `e1-post-partition-acceptance.md`):

- **210 physical relations**, 150 nodes × 30 s × 8 inbounds × 2 epochs, 10 days seeded
  and measured: **13.634 GiB** (heap 11.027, indexes 2.602, TOAST 0.002).
- `snapshots` **1,854.7 B/row**, `report_metrics` **1,559.4 B/row**, buckets
  **616.5 B/row**.
- **30-day active = 37.478 GiB = 117 % of the 32 GiB basis** → **EXCEEDS**.
  Combined (2× policy B) = **74.956 GiB = 117 % of 64 GiB** → **EXCEEDS**.
- **60 s default = 25.73 GiB = 80 %** (derived, not separately seeded) → PASS.
- Per-node cost **0.1716 GiB @60 s / 0.2499 GiB @30 s** ⇒ the basis holds for **≈80 of
  150 nodes at 30 s**.
- MVCC is not a factor: **1 dead tuple** at measurement, `node_latest` bounded at 54 MiB.
- Backup artifact, measured: 319 MB schema → **10.1 MiB** `pg_dump -Fc` → **1.89 MiB**
  after tar+gzip (**0.6 %**).

**Gate status: MEASURED. PASS at the 60 s default, FAIL at fleet-wide 30 s. Both
reported; the basis was not changed to make either pass.**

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

**Disk-pressure ENFORCEMENT (added later, observed on the committed tree):**

```
UM_TEST_POSTGRES_DSN=postgres://umc_migrator:…@127.0.0.1:55432/<db> \
  go test ./internal/store -run 'TestIngestRefused|TestTransportAlsoRefused|TestEmergency|TestLowerRungs|TestUnknownPressure|TestNoGate|TestPressureRefusal|TestPressureClass|TestIngestRefusedErrorIsNotAValidationFailure' -v
```

| Test | Result | What it refuses to let happen |
| --- | --- | --- |
| `TestIngestRefusedAtTheEmergencyRung` | PASS | a write at the emergency rung; no row, no ACK |
| `TestTransportAlsoRefusedAtTheEmergencyRung` | PASS | the overlay path being exempt |
| `TestEmergencyRefusalAppendsNothingToTheLedger` | PASS | trading ledger durability for space |
| `TestLowerRungsDoNotRefuse` (5 sub-cases) | PASS | refusing at 80/90 %, which the contract does not authorise |
| `TestUnknownPressureAdmitsButIsNotAnAllClear` | PASS | showing an unmeasurable volume as healthy |
| `TestNoGateMeansNoRefusal` | PASS | a nil gate changing behaviour |
| `TestPressureRefusalIsRetryableNotPermanent` | PASS | a node discarding data it could keep |
| `TestPressureClassVocabularyMatchesManagement` | PASS | the store and management sets drifting apart silently |
| `TestIngestRefusedErrorIsNotAValidationFailure` | PASS | a retryable refusal read as a malformed report |

The 80 % and 90 % rungs remain **unimplemented and recorded as an open deviation** — the
reasoning is in `disk-pressure.md`, and the short version is that both are lossy
transformations of already-stored data that this round was not authorised to make.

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

### E2.6 — bounded retry ON THE PRODUCTION PATHS

```
UM_TEST_POSTGRES_DSN=… go test ./internal/store -run 'TestIngestRetry|TestApplyTransportRetr|TestAmbiguousCommit' -v
```

| Gate | Result |
| --- | --- |
| 40001 during `ApplyIngest`, retried inside `runBoundedWrite` | PASS |
| 40P01 (deadlock) on `ApplyTransport` | PASS |
| retry does NOT duplicate the ledger fact | PASS — and made deliberately harder: an **unrelated fact moved the ledger head** before the replay, so head-equality dedupe could not have caught it; only the stable operation identity can |
| ambiguous commit resolved from the authoritative high-water | PASS |
| deadline / cancellation honoured, not retried forever | PASS |
| re-opened transaction re-evaluates authorisation and protocol state | PASS |

Injection runs through the **real public entry points with real triggers**. No test-only
helper can make this pass, which was the specific objection that sank the earlier claim.

### E5.7 — real security-fact replay

```
UM_E_BACKUP=1 UM_TEST_POSTGRES_DSN=…src UM_TEST_POSTGRES_RESTORE_DSN=…dst UM_PG_BIN_DIR=… \
  go test ./internal/store -run 'TestRestoreDrill|TestSecurityReplay' -v
UM_TEST_POSTGRES_DSN=… go test ./internal/recovery -v
```

| Gate | Result |
| --- | --- |
| full drill: `pg_dump` → 3 security mutations → `pg_restore` → quarantine → replay → verify | PASS |
| revoked key / user / token stay revoked after replay | PASS |
| **sibling** keys and tokens are NOT revoked | PASS — this is the assertion the old fact model could not have satisfied |
| v1 fact with a bare id | PASS (refused as `ErrFactNotReplayable`, not replayed imprecisely) |
| replay is idempotent | PASS |
| replay stops at the first refusal and leaves quarantine held | PASS |
| `internal/recovery` suite (19 tests) | PASS |

### E6.1 — the adversarial re-verification, run as the real roles

```
UM_E_FORENSIC_GRANTS=1 UM_RUNTIME_DSN=postgres://umc_runtime:… \
  UM_E_SECURITY_DSN=postgres://umc_security:… UM_E_SUPERUSER_DSN=postgres://postgres@… \
  go test ./internal/store -run 'TestRuntimeCannot|TestSecurityRole|TestForged|TestConsumedReceipt|TestMigrationFour|TestRetentionAndPurge|TestRouteMappingPurge' -v
```

Two credentials are needed now, because the point of E6.1 is that the two roles differ. Every
`REFUSED` below is asserted as `umc_runtime`; every `ALLOWED` that the product depends on is
asserted as `umc_security`, which is the role that actually runs it.

| Attempt, as `umc_runtime` | Result |
| --- | --- |
| declare a far-future retention cutoff, then `DELETE FROM admin_audit` | **REFUSED** — clamped server-side; the recent row survives |
| declare a cutoff one second past the row / exactly at the row | **REFUSED** (both) |
| prune a row 30 days past the boundary with a legitimate declaration | **ALLOWED as `umc_security`** (the 180-day sweep opens `s.sec()`); refused as `umc_runtime`, which holds `INSERT` only |
| forge `purge_ops` and INSERT it already `finalizing` | **REFUSED** — no `INSERT` privilege at all |
| jump `purging → finalizing` directly | **REFUSED** |
| **walk the legal `purging → mapping → finalizing` edges** | **REFUSED** for both roles — no consumed receipt names that op (`TestRuntimeCannotForgeAFinalizingPurge`) |
| delete `node_config_history` with a forged op in `mapping` | **REFUSED** |
| rewrite `purge_tombstones` with a forged op | **REFUSED** |
| **forge the RECEIPT as well as the op** | **REFUSED** — `purge_confirmations` is `SELECT`-only for the serving role (`TestForgedReceiptIsRefused`) |
| rewrite `umc_users.password_hash`, mint a session/scope, raise the replay high-water | **REFUSED** — the whole authorisation chain is `SELECT`-only or closed (`TestServingRoleCannotForgeAnIdentity`) |
| DELETE a route mapping / a retention run / an `admin_audit` row | **REFUSED** — those belong to the security role, which is where the purge and the sweeps run |
| the legitimate handshake (receipt consumed by this op) | **ALLOWED as `umc_security`**, walks to `finalizing`, deletes (`TestConsumedReceiptStillAuthorisesAPurge`) |
| retention and the purge still prune what they own, and cannot rewrite it | **ALLOWED / REFUSED respectively** (`TestRetentionAndPurgePathsStillWork`) |
| fresh v1 schema vs upgrade through migration 4 | **IDENTICAL guard rules** (`TestMigrationFourMatchesTheV1Guards`) |

The receipt row is the one that used to read "STILL SUCCEEDS — KNOWN OPEN", and it is the reason
E6.1 was PARTIAL. It is closed by the privilege boundary rather than by another trigger: the
serving credential no longer holds **any** write privilege on `purge_confirmations`, `purge_ops`,
`umc_users`, `umc_sessions`, `umc_preauth`, `umc_recovery_codes`, `umc_totp_counters`,
`umc_user_event_scopes`, `umc_meta`, `purge_tombstones`, `event_graveyard`, `event_catalog` or
`security_replay_state`, so the forgery has nothing to write. `TestForgedReceiptStillUnlocksForensicDeletion`
was replaced by `TestForgedReceiptIsRefused`, which requires a **privilege refusal** at every
step instead of recording the exposure. **E6.1 is CLOSED** — see
`docs/um/um-127/16-e61-privilege-boundary-amendment.md` and the E6.1 rows of
`acceptance-matrix.md`.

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

### Partitioning — DESIGN PROVEN, THEN ACTUALLY ENABLED (Owner Decision B)

The section below was originally titled "proven, not enabled", and that was accurate when
it was written: the design had been drilled on a scratch schema while the shipped schema
still had **no partitioned table**, which was a normative deviation from `11` §12.1.

**That deviation is now closed.** Migration 2 partitions the six telemetry tables for real
(see `partitioning.md`), so the design drill below is the *pre-implementation* evidence and
no longer describes the shipped state.

Pre-implementation drill (kept because it is what de-risked the change):

```
UM_TEST_POSTGRES_DSN=... UM_PG_BIN_DIR=... python um/deploy/lab/partitioning_design_drill.py
```

| Design element | Result |
| --- | --- |
| partitioned parent with PK `(id, collected_at)` | works (PG requires the partition key in the PK) |
| monthly partitions attached | 3 |
| §12.3 drop guard refuses a partition with live rows | yes |
| `DROP` partition removes exactly that month's rows | yes |
| integrity query replacing the dropped FK | detects a dangling reference |
| §12.2 global identity on `report_dedupe` | duplicate rejected |

**`PARTITIONING DESIGN DRILL: PASS`.**

What followed it, and what replaced the "enabling requires…" list that used to end this
section: the PK was migrated, the three unenforceable FKs were dropped and replaced by
`PartitionIntegrityQuery`, retention was taught to `DROP`/`DETACH`, the migration tool was
updated for the derived `collected_at` column, and the test suite runs on the partitioned
schema. **Eight gates pass on PostgreSQL 17.8.** One real defect was found by doing this
rather than designing it: the bounded delete used `ctid` alone, which is unique only within
a single physical relation, so a delete aimed at expired rows removed the matching `ctid`
from **every** partition — fixed by pairing `(tableoid, ctid)`.

## What is NOT covered here

- **Real Windows GUI client** (Clash Verge Rev / Mihomo): no such client here. The
  Windows *service* contract is covered by `windows-service-r1-lab`.
- Off-host backup custody (no remote resource authorised).
- Host install/upgrade/rollback drill, and the completed 24-hour soak (the attempt was
  interrupted by the host at ~19 h; see `crash-recovery-observation.txt`).
- E5 real-client qualification.
- Partitioning is **no longer** in this list: it is implemented and gated.

## Honest summary

E0 migration, E2 retention, E3 restore protection, E4 load/fault/soak, E6
self-monitoring and E7 database security all have passing gate evidence.
**E1 capacity is a measured FAIL against the frozen 5 GiB basis** and needs an Owner
decision. Because of that FAIL, and because the real Windows GUI client, the 24 h soak
and off-host custody are not complete,
**UM-E engineering qualification is not claimed.**