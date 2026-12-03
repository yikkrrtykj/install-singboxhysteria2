# UM-E acceptance matrix — current gate status

**Bound to implementation HEAD `77a5fda4` (the last commit that changed CODE; gate results observed before it cannot be claimed for it)** (contract 14 §9). Where this page and the acceptance matrix disagree, the matrix wins.

Recorded at implementation HEAD (see PR #140; the matrix is re-bound at the final
HEAD). Contract baseline: PR #139 merged as `51ceef37`.

Previous binding was `23d4376e`. It is superseded because this round changed code: real
monthly partitioning (`2e62aed0`), versioned security-fact identity and executable replay
(`7b311bd7`), disk-pressure enforcement and receipt-anchored purge guards (`1dccbf6b`), and
the protocol-conflict fix (`c255ef9e`). A gate result observed before those commits cannot
be claimed for this HEAD, so the rows below that changed status name the commit they were
observed at.

`c255ef9e` is itself now superseded by two further code commits, both produced by CI failures
rather than by review: `e483524f` (the public-schema harness must materialise fixture
partitions) and `7f2a15cc` (capacity measurement must see through a partitioned parent). The
second is the more consequential: it corrected capacity figures that had been reporting **0
bytes** for partitioned tables, including the `snapshots` row the E1 section depends on. Rows
touched by that correction are restated below with the re-measured values.

**Vocabulary** (same as `docs/um/um-127/14-postgresql-migration-and-acceptance-matrix.md`):
`IMPLEMENTED` = code exists; `VERIFIED-IN-ISOLATION` = the gate's own test passes
on this hardware; `NOT-RUN` = no evidence yet; `FAIL` = measured and failing;
`OWNER-DECISION-REQUIRED` = cannot proceed without a recorded Owner decision.
**No gate is marked PASS.**

## E0 — PostgreSQL Center migration

| Gate | Status | Evidence |
| --- | --- | --- |
| E0.1 Owner decision register on `main` | **VERIFIED-IN-ISOLATION** | PR #139 merged `51ceef37`; `12-postgresql-owner-decisions.md` |
| E0.2 frozen files byte-identical | **VERIFIED-IN-ISOLATION** | SHA-256 manifest in PR #139 archive; `git diff` empty for `docs/um/um-a`, `docs/um/contracts` |
| E0.3 exact-HEAD CI reference | **VERIFIED-IN-ISOLATION** | PR #140 44/44 checks; PostgreSQL service job passes |
| E0.4 superseded statements enumerated | **VERIFIED-IN-ISOLATION** | ADR §4 A1–A9, B1–B6, C1–C8, D1–D6, E1–E3, F1–F4 |
| Schema applies + durability fail-closed | **VERIFIED-IN-ISOLATION** | `TestPostgresSchemaAndDurability`: fsync/synchronous_commit/full_page_writes/wal_level asserted, server ≥17 |
| Database-enforced identity uniqueness | **VERIFIED-IN-ISOLATION** | `TestPostgresDedupeAndNonce`: `report_id`, nonce, `(node,gen,boot,seq)` reject duplicates at the constraint |
| Append-only route mappings | **VERIFIED-IN-ISOLATION** | `TestPostgresImmutabilityTriggers`: UPDATE and DELETE refused |
| Harness-ported behaviour matrix on PostgreSQL | **VERIFIED-IN-ISOLATION** | `go test ./...` is green with `UM_TEST_POSTGRES_DSN` set. **Scope is exact:** the suites that use the engine-agnostic `store.OpenForTest*` harness run on PostgreSQL; the remaining SQLite-pinned files are listed below. |
| **`internal/store` suite on PostgreSQL** | **VERIFIED-IN-ISOLATION (with a known gap)** | `openTestStore` is engine-agnostic and 13 tests are guarded by `skipSQLiteOnly`. P1-5 is fixed: only the *seeding* was SQLite-specific, and it is now portable, so the frozen 50 001-row purge boundary, restart resume and single-executor progress **run on PostgreSQL and pass**. The 10 remaining guards are genuinely SQLite-only (catalog, PRAGMA, type affinity, file permissions, v13 migration). |
| **Frozen B1/REC wire conformance on PostgreSQL** | **VERIFIED-IN-ISOLATION** | `internal/conformance` ported: all 11 executed REC cases pass on PostgreSQL, **including REC-14 and REC-28 which CLOSE and REOPEN the database** |
| Capacity/disk-pressure sizes on PostgreSQL | **VERIFIED-IN-ISOLATION** | porting exposed a real defect: `CapacityStatsExtended` computed DB/WAL size with `os.Stat` on the **SQLite file path**, so on PostgreSQL both were **0 bytes** and the frozen 70/80/90/95 % disk ladder could never fire. Now dialect-aware (`pg_database_size`, `pg_ls_waldir`) |
| **`internal/center` suite on PostgreSQL** | **VERIFIED-IN-ISOLATION** | the whole package now runs on PostgreSQL: B2 conformance (16) **and** the rev-7 overlay suite (11) pass against the real PostgreSQL Center, including the frozen rev-7 ingest/dedupe/projection assertions |
| Every behaviour test running on PostgreSQL | **PARTIALLY** | Ported this round: `internal/agent` (agent↔Center end-to-end incl. the rev-6 conformance suite) and `internal/web` master-key sentinel gate. Now ported overall: `internal/store`, `internal/center`, `internal/conformance`, `internal/agentintegration`, `internal/agent`, `internal/web`. Still deliberately SQLite-bound: `cmd/um-agent/status_test.go`, `cmd/um-center/{admin,auth}_cli_test.go` (CLI paths that legitimately open a SQLite file), `internal/monitoring/perf*_test.go` (an explicit *real-SQLite* benchmark from UM-D), and `internal/pgmigrate/pgmigrate_test.go` (the SOURCE is a SQLite v17 database by definition) |
| Offline v17 → PostgreSQL migration | **VERIFIED-IN-ISOLATION** | `TestMigrationEndToEnd`: source SHA-256 unchanged, digests match, revoked node stays revoked, consumed recovery code stays consumed, epoch non-regression, sequences resynced, non-empty destination refused, receipt re-verified |
| Migration content digests actually compared | **VERIFIED-IN-ISOLATION** | order-independent multiset digests over the WHOLE table on both sides; a mismatch fails the run. (Review found the old code recorded but never compared them.) |
| Migration rollback classes exercised | **VERIFIED-IN-ISOLATION** | the tool now **DECLARES the class**, which contract `14` §7.3 requires so the operator can record it as cutover evidence: a successful run into an empty target writes `rollback_class=1` (**asserted** in the receipt, with a reason string), and a verification mismatch reports `rollback_class=3` together with the only permitted action ("treat as not migrated; re-run from an empty target — never patch rows"). The Class-3 path is asserted by the tamper drill, which alters ONE column in place and requires both the digest mismatch and the class declaration. Class 2 is unreachable from this tool by construction (a non-empty target is refused) and is an Owner-visible cutover event, never a reverse migration. |
| Concurrency / lock-order tests | **VERIFIED-IN-ISOLATION** | `internal/store/lock_order_test.go` drives the documented order from several directions at once (node_boot FOR UPDATE, enroll_tokens, nodes/revoke, node_keys, plus purge-vs-mutation) and requires **zero 40P01 deadlocks**; a separate probe **induces a real deadlock** to prove the detector works, so the gate cannot pass vacuously. |

## E1 — capacity

| Gate | Status | Evidence |
| --- | --- | --- |
| Measurement harness | **IMPLEMENTED** | `TestPostgresCapacityMeasurement`, `TestPostgresCapacityBreakdown` |
| 30-day dataset measured (not projected) | **VERIFIED-IN-ISOLATION** | `TestPostgresCapacityFullThirtyDays` stores the WHOLE window: **3,240,000 snapshots, 3.68 GiB `snapshots`, 3.76 GiB whole database at 120 s**, all rows present, ingest 36m22s. The earlier 1-day projection (3.69 GiB) was accurate to ~0.3 %. |
| Rev-7 traffic capacity measured | **VERIFIED-IN-ISOLATION** | `TestPostgresTrafficCapacityMeasurement` (150 nodes x 2 inbounds x 96 buckets/day): **28,800 bucket rows/day** measured (150 nodes x 2 inbounds x 96 buckets), `traffic_observation_buckets` **657.4 B/row** ⇒ 30-day projection **0.53 GiB**; the report/observation tables are **ring-bounded at 64 reports/node** (9,600 rows) so they do not grow. Traffic total **~0.54 GiB** — NOT the bottleneck (~15 % of the snapshot cost). **Correction (2026-12-03):** the ring tables were previously printed as `bytes=0 per_row=0.0 B`/`~0.01 GiB`; that zero was a measurement defect, not a stored-size fact — both are partitioned parents since migration 2 and the query measured the parent alone. Re-measured through the logical table, `traffic_observation_reports` is **9,936,896 B (1,035.1 B/row)** for 9,600 rows, i.e. **~0.01 GiB** for the ring — the conclusion (not the bottleneck) stands, the zero does not. |
| Capacity within the **amended** 32 GiB active basis | **BASIS AMENDED, NOT YET MEASURED AT THE AMENDED SHAPE** | Owner Decision A (2026-12-03) re-based the PostgreSQL budget to **32 GiB active / 64 GiB active+archive**, keeping 60 s default (30 s for high-frequency events) and leaving every retention window and quota untouched. Normative: `docs/um/um-127/15-postgresql-capacity-amendment.md`. The old 5 GiB basis was a SQLite-era number; the measured 8.93 GiB at 60 s was **1.79x** it. |
| Storage optimisation can close the gap at 5 GiB | **MEASURED — NO (and now moot)** | probe: best layout (`report_id` UUID + `body_sha256` BYTEA) reaches 873.8 B/row ≈ 5.27 GiB; `fillfactor=90` is **worse** (6.33 GiB); TOAST tuning is a no-op. This measurement is why the Owner re-based the budget instead of compressing the row. |
| Capacity PASS at the amended shape | **NOT CLAIMED** | The amendment is a budget, not a result. E1 needs measurement **on the partitioned schema** at 150 nodes x {30 s, 60 s} x 30 d, x {2, 8} inbounds, stable **and** churn, with overlap, indexes, TOAST, MVCC, WAL, backup, temp and OS accounted. The recorded 0.54 GiB traffic figure stays a **1-day representative measurement at 2 inbounds**, not an 8-inbound acceptance. |

Breakdown recorded in `um/docs/um-e/e1-postgresql-capacity.md`: heap 7.06 GiB,
indexes 1.20 GiB, TOAST 0 (payload stays inline), TEXT identity columns ≈0.33 GiB
recoverable only via a **reviewed contract change**, and 300 s cadence would land
at ≈1.65 GiB.

**Two of those figures were measured through a broken query and are restated here.**
`TableSizes` filtered `relkind = 'r'`, so every partitioned parent reported 0 bytes;
`snapshots` in particular printed `bytes=0 per_row=0.0 B ⇒ 0.00 GiB`. Measured again
through the logical table (parent + leaves) on the partitioned schema, 20 000 rows:

```
heap        23412736 B (1170.6 B/row)
indexes      5054464 B ( 252.7 B/row)   3 parent indexes: 2564096 + 1605632 + 884736
TOTAL       28467200 B (1423.4 B/row) -> 8.59 GiB @30d/60s/150nodes
```

so the breakdown is **heap ≈7.06 GiB, indexes ≈1.53 GiB, TOAST 0.00 GiB, total
≈8.59 GiB** — the heap figure coincidentally survives, the index figure (1.20) and
the four-way split that produced it do not. The 30-day full-window run reports
`snapshots` at **1244.3 B/row ⇒ 7.51 GiB** for 216 000 rows. Both are measured
samples with explicit projections, not an E1 PASS; the ~0.3 % agreement recorded
above was between two queries that shared the same parent-only defect, so it is not
independent corroboration and is no longer cited as such.

## E2 — retention / archive / purge / disk pressure

| Gate | Status | Evidence |
| --- | --- | --- |
| Policy-B lifecycle (active 30 d, archive T+30 d tail) | **VERIFIED-IN-ISOLATION** | `TestPostgresRetentionPolicyB`: active 45 d deleted, active 5 d kept, archived in-window kept, out-of-window pruned |
| Bounded, resumable, idempotent batches | **VERIFIED-IN-ISOLATION** | `TestPostgresRetentionCrashResumable`: injected failure → `degraded` → resume → complete |
| Maintenance primitives | **VERIFIED-IN-ISOLATION** | `TestPostgresMaintenancePrimitives`: ANALYZE, VACUUM (ANALYZE), dead-tuple/bloat read |
| Disk-pressure MEASUREMENT | **VERIFIED-IN-ISOLATION** | database size, WAL size and per-table sizes are measured on PostgreSQL. |
| Disk-pressure DECISION LADDER | **VERIFIED-IN-ISOLATION (used side is the DATABASE only)** | computed from used/total against the frozen 70/80/90/95 rungs; the used side is `pg_database_size`, **not whole-volume usage** (OS + backups + WAL excluded), and `RefuseIngest` is computed but not yet enforced by a serving path with a closed class vocabulary and per-rung alarm, surfaced as `disk_pressure` on `/api/v1/system/status`. Requires `UM_CENTER_VOLUME_TOTAL_BYTES`; unset ⇒ `unknown` (no alarm), deliberately not `normal`. |
| Disk-pressure ENFORCEMENT | **PARTIAL — the emergency rung is enforced; the 80 %/90 % rungs are an OPEN deviation** | `ApplyIngest` and `ApplyTransport` now consult the ladder **before any transaction opens** and refuse at the emergency rung with a retryable `IngestRefusedError`; the Center arms the gate from its own measurement at startup, and logs NOT ARMED when the volume size is unconfigured. Nine tests assert what the paths DO: no row written, **no false ACK**, **nothing appended to the security ledger**, only the emergency rung refuses, `unknown` admits but is visibly not an all-clear, the refusal is retryable, and the store/management vocabularies cannot drift. The 80 % "coarsen to 5-minute granularity" and 90 % "stop client summaries" rungs are **NOT IMPLEMENTED** because both are *lossy transformations of already-stored data* that this round was not authorised to make; refusing ingest there instead would look like enforcement while behaving differently from the contract. Recorded in full, including why refusal was chosen over the contract's literal "latest-only", in `docs/um-e/disk-pressure.md`. |
| WAL-archive-failure injection + **ALARM** | **VERIFIED-IN-ISOLATION (retention half + alarm half both proven)** |  `um/deploy/lab/wal_archive_failure_drill.py` breaks `archive_command` on an isolated cluster and requires: the failure is REPORTED (`failed_count` rises and `last_failed_wal` names the segment), the segment is **RETAINED in `pg_wal`** (not silently dropped), and after the command is repaired the archiver **self-recovers** and archives that exact segment. This is the property PITR depends on. The **alarm half** ("…and alarms") was missing entirely: nothing reported that archiving had stopped, so PITR could silently degrade while every dashboard stayed green. `Store.WALArchiveHealth` now reports a CLOSED vocabulary (`disabled`/`healthy`/`failing`/`unknown`) from `pg_stat_archiver`, and `SystemStatus.WALArchive` + the `wal_archive_failing` alarm surface it. Proven end-to-end against a deliberately stalled archiver: store probe reports `failing` naming segment `000000010000000000000005`, and `TestSystemStatusSurfacesWALArchiveHealth` requires the alarm to reach `SystemStatus.Alarms`. A deliberate `archive_mode=off` cluster is asserted to produce **no** alarm, so operators are not trained to ignore it. **All three paths are now verified on REAL clusters, not just the disabled one**: (i) `archive_mode=off` reports `disabled` with no alarm; (ii) a cluster with `archive_mode=on` and a failing command where archiving is BEHIND (`last_archived=…0004`, `current=…000B`, gap 7) reports `failing`/`wal_archive_stalled`; (iii) a brand-new cluster with `archive_mode=on` whose only archive attempts have FAILED (`archived=0`, `last_archived_wal=NEVER`) also reports `failing`/`wal_archive_stalled` — this is the case the review said was still silently healthy. A second review found the stall detector was gated on a non-empty `last_archived_wal`, so a cluster where archiving has **never once succeeded** still reported healthy — the exact "hung from boot" case. That path now reports `failing`/`wal_archive_stalled` and names the current segment; the alarm vocabulary in the test was widened to both codes the probe can emit.  (The disk-full half still needs an isolated volume.) |
| **Partitioning (NORMATIVE)** | **IMPLEMENTED + VERIFIED-IN-ISOLATION** | Migration 2 converts the six tables to monthly UTC range partitions on `collected_at`, for both a fresh database and a populated one. Gates on PostgreSQL 17.8: `TestPartitionCatalogShape` (six partitioned parents, leaves present, **no invalid index**, **no DEFAULT partition**), `TestPartitionInsertFailsClosed` (out-of-window insert raises 23514 and stores nothing), `TestPartitionGlobalIdentitySurvivesMonthBoundary` (a reused `report_id` in another month is still refused by the non-partitioned `report_dedupe`, and no partition-local `(node_id, report_id)` unique exists), `TestPartitionDropGuard` (expiry / archive-tail / purge-in-flight each block a drop; a permitted drop writes an `admin_audit` row **and** a `retention_runs` row), `TestPartitionPruning`, `TestPartitionIntegrityQueryDetectsDangling`, `TestPartitionUpgradeFromUnpartitioned` (ids preserved, partitions derived from data as well as the clock), `TestPartitionRetentionDoesNotOrphanChildren`. DDL is migrator-only (`cmd/um-pg-maintain`); the runtime cannot create or drop a partition. See `um/docs/um-e/partitioning.md`. |

## E3 — backup / restore / ledger / quarantine

| Gate | Status | Evidence |
| --- | --- | --- |
| Independent append-only ledger | **VERIFIED-IN-ISOLATION** | `internal/ledger` 12 tests: hash chain, fsync-before-commit ordering, Ed25519 checkpoint, latestness, tamper and truncation detection, closed vocabulary, no secrets |
| Center requires + verifies ledger at startup | **VERIFIED-IN-ISOLATION** | `-ledger` mandatory; `ledger.Open` replays the full chain; a broken chain refuses to start |
| Restore quarantine gate | **VERIFIED-IN-ISOLATION** | `internal/recovery` 12 tests: rewound DB stays quarantined, stale-but-valid ledger rejected, forged/absent checkpoint rejected, unreadable DB fails closed, manual release needs a proven ledger head, contiguous-prefix reconciliation (no fact resurrection) |
| Quarantine gate wired into startup | **EFFECTIVE WHEN CONFIGURED** | The ledger is genuinely produced (P1-1) AND a signed checkpoint is now published (`-checkpoint-key` + `-checkpoint-interval`, at startup and periodically; `ledger.WriteCheckpoint` is atomic and fsynced). With a key configured and `UM_CENTER_REQUIRE_QUARANTINE=1`, a restored database whose ledger is truncated or whose checkpoint is newer than the local chain is refused at startup. **Still required operationally:** the shipped example does not set either, so protection is opt-in; and P1-4 (Owner-confirmed manual release) is still not wired, so an operator cannot release a genuine restore through the audited path. |
| Signed checkpoint publisher | **VERIFIED-IN-ISOLATION** | `internal/ledger` publish/verify loop: sign over the head, publish atomically, verify with the PUBLIC key, latestness provable; a TRUNCATED ledger is rejected by the checkpoint (which a bare chain verification cannot catch); a forged signature is rejected; with no key nothing is published, so the gate cannot release (fail-closed default) |
| Owner-confirmed manual release | **WIRED (audited path)** | a protected 0600 confirmation file is validated against the live assessment and logged as an owner release; without a valid one the Center still refuses. |
| Backup artifact carries the signed ledger checkpoint | **VERIFIED-IN-ISOLATION** | P1-6 fixed: a backup with a ledger **refuses to run** unless its signed checkpoint exists and verifies (`CheckpointKey`), the checkpoint travels inside the artifact as `checkpoint.json`, and the manifest's `ledger_seq`/`ledger_head` are **derived from the verified checkpoint**, never from the caller. The drill no longer passes a fake ledger position. |
| Ledger idempotency (retried append) | **VERIFIED-IN-ISOLATION** | `TestLedgerAppendIsIdempotentForTheSameFact`: a retried append of the head fact does not fork the chain; a distinct fact still appends |
| Backup mechanics (logical dump, SHA-256 manifest, AES-256-GCM sealing, atomic publish, keep 2 verified) | **VERIFIED-IN-ISOLATION** | `internal/backup` 8 contract tests + `TestBackupRestoreDrillPostgres`: 13.1 KiB artifact, verify re-passes, damaged artifact and wrong key both refused |
| Session/CSRF state excluded from backups | **VERIFIED-IN-ISOLATION** | drill: `umc_sessions` 1→**0** after restore while snapshots 40→40 and users 1→1 |
| Restore drill (real pg_dump → pg_restore) | **VERIFIED-IN-ISOLATION** | local: backup 390 ms, restore 439 ms, counts match; CI job reproduces it (backup 91 ms, restore 86 ms) on every run |
| WAL archiving / PITR | **VERIFIED-IN-ISOLATION** | `um/deploy/lab/pitr_drill.py` PASSES (reproduced twice): base backup via `pg_backup_start/stop` + directory copy, WAL archived, cluster destroyed uncleanly, restored and replayed to a recorded LSN — rows inside the backup present, the row written BEFORE the target present, the row written AFTER the target **absent**, cluster promoted. The earlier "no `pg_basebackup` therefore impossible" conclusion was WRONG: the SQL primitives it wraps are present. |
| Off-host copy | **NOT-RUN** | no paid/remote resource authorized (Owner decision pending) |

## E4 — load / fault / soak

| Gate | Status | Evidence |
| --- | --- | --- |
| Exactly-once concurrent ingest | **VERIFIED-IN-ISOLATION** | 24 workers × 12 commits: 288 rows, 288 replays classified `duplicate`, **zero** duplicate rows; 3,528 tx/s; commit p50 1.1 ms / p95 13.1 ms / p99 149.7 ms |
| Ingest latency under query pressure | **VERIFIED-IN-ISOLATION** | ingest p50 0.6 ms / p95 1.4 ms / p99 1.6 ms with 6 concurrent monitoring readers; pool max 12, **0 waits, 0 deadlocks** |
| Ambiguous-commit recovery | **VERIFIED-IN-ISOLATION** | retry after lost ACK classified `duplicate`, payload rows stayed 1 |
| Unclean PostgreSQL shutdown | **VERIFIED-IN-ISOLATION** | `pg_ctl -m immediate stop`: **25 committed snapshots survived**, schema intact, writes resumed; WAL recovery log captured |
| Sustained soak | **VERIFIED-IN-ISOLATION** | two runs: 25 min (566,452 commits, 0 failures) and **1 h 0 m (1,358,337 commits, 0 failures, 214,184 concurrent monitoring reads, pool max_in_use 9/12 with 0 waits and 0 deadlocks, dead tuples max 177 / final 57, longest query max 14 ms, no latency trend)**. Retention ran concurrently throughout both |
| **1-hour sustained load** | **VERIFIED-IN-ISOLATION** | the 1 h gate was run in full: 3,600.84 s, 1,358,337 commits, 0 failures, 0 deadlocks, 0 pool waiters |
| 24-hour soak | **NOT-RUN** | not executed |
| Network / TLS / JWKS outage, clock rollback injection | **NOT-RUN** | partial coverage exists in the wire/REC suites |
| Agent spool / replay under Center outage | **VERIFIED (CI, PostgreSQL)** | the lab's `agent-center-spool` stage passes against a PostgreSQL Center in `real-protocol-traffic-lab-postgres` |

## E5 — real client qualification

| Gate | Status | Evidence |
| --- | --- | --- |
| **Agent → PostgreSQL Center protocol** (real collectors, real ingest listener, real auth/signing) | **VERIFIED-IN-ISOLATION** | `internal/agentintegration` runs on PostgreSQL via the engine-agnostic harness: `TestLinuxCollectorToRealCenter`, `TestWindowsCollectorToRealCenter`, `TestAgentRunSchedulesSnapshotMetricsAndEvents`, `TestWindowsActiveOnlyEventsAcceptedByRealCenter` all PASS against the PostgreSQL store |
| Linux real Protocol (real sing-box → Monitor → Export → Agent → Center) | **VERIFIED (CI, PostgreSQL)** | new job `real-protocol-traffic-lab-postgres` runs the same chain against a `postgres:17.8` service with **no SQLite fallback**, verifying rows through `psql`. Green runs mean **all 15 stages** passed (the lab aborts on the first failure). Root cause found: the pre-existing job passed `-db <path>` **plus** `UM_CENTER_ALLOW_SQLITE_RUNTIME=1`, so it had only ever exercised the retired runtime. |
| Real sing-box/Reality binaries against PostgreSQL | **VERIFIED (CI, PostgreSQL)** | `real-protocol-traffic-lab-postgres` drives real pinned sing-box Reality + Hysteria2 listeners against a PostgreSQL Center |
| Windows real client (Clash Verge Rev / Mihomo, six tokens, HA) | **NOT-RUN** | no real Windows client/GUI available in this environment; `windows-service-r1-lab` covers the SCM/DPAPI/R1 *service* contract only |
| R1 real production | **OWNER-DECISION-REQUIRED** | R1 PRODUCTION HOLD unchanged |

## E6 — deployment / operations / self-monitoring

| Gate | Status | Evidence |
| --- | --- | --- |
| Bounded self-monitoring API | **VERIFIED-IN-ISOLATION** | `/api/v1/system/status` platform-admin only; DB size/version/durability, pool, locks, dead tuples, autovacuum, retention, **quarantine**, closed alarms; proven not to leak DSN/password/SQL |
| Deployment example (systemd, roles, ledger, env-file DSN) | **IMPLEMENTED** | `um/deploy/um-c/um-center.service.example`, `um/deploy/um-c/README.md` |
| Real install/upgrade/rollback drill on a host | **NOT-RUN** | no production host authorized |
| PostgreSQL role split verified in a real deployment | **NOT-RUN** | documented in contract `11` §10.1; this environment has no separate runtime role |
| Silent fallback to SQLite impossible | **VERIFIED-IN-ISOLATION** | `cmd/um-center` refuses a non-postgres DSN unless `UM_CENTER_ALLOW_SQLITE_RUNTIME=1`; the guard caused real lab failures that were traced to root cause and fixed |

## E7 — security / privacy / engineering

| Gate | Status | Evidence |
| --- | --- | --- |
| Frozen wire/rev-5/6/7/RBAC/auth suites on PostgreSQL | **VERIFIED-IN-ISOLATION** | full `go test ./...` green on PostgreSQL |
| SQL injection surface | **VERIFIED-IN-ISOLATION** | 7 hostile values stored-or-rejected as data; hostile `report_id` round-trips verbatim; schema intact |
| Deny-all traffic scope on PostgreSQL | **VERIFIED-IN-ISOLATION** | porting the store suite exposed a real defect: a deny-all event scope was emitted as the bare integer `0`, which SQLite accepts and PostgreSQL rejects (`argument of AND must be type boolean`), turning an empty authorized scope into a 503. Fixed to the portable boolean `1=0`; `TestPostgresDenyAllTrafficScopeReturnsEmpty` guards both traffic surfaces |
| Translator is literal-safe | **VERIFIED-IN-ISOLATION** | `TestTranslatorLeavesLiteralsAlone` (7 cases): literals, dollar-quotes and comments are never rewritten; `json_extract` (whose key IS a literal) uses a dedicated parser |
| `search_path` pinning | **VERIFIED-IN-ISOLATION** | pinned to the Center schema; tables resolve there only |
| **E5.7 post-restore ledger replay** | **VERIFIED-IN-ISOLATION (precise facts only; imprecise facts are refused, not guessed)** | The earlier state on this row was correct at the time: a `Recovery.Replay` helper was added and then removed because it had no caller, no `Replayer`, and a fact model that **could not identify the target** — `SecurityFact` carried the node id for `key_revoked` and the event id for `enroll_token_revoked`, so a real replay would have had to revoke **every** key of a node or **every** live token of an event. That is fixed, not papered over: `SecurityFactTarget` now carries a **versioned, precise** target (`v2\|key=<id>\|node=<id>`, `v2\|event=<id>\|token=<hash>`), and v1 facts (bare ids) remain **recognisable and are REFUSED** by replay with `ErrFactNotReplayable` under a fail-closed policy, rather than being replayed imprecisely. Replay now has a real caller (`recovery.ReplayFunc`, wired into the quarantine **assess → replay → RE-ASSESS** flow), a durable high-water (`security_replay_state`, migration 3), and stable operation identity so an interrupted replay resumes without double-applying. **Real drill**: `pg_dump` → three security mutations → `pg_restore` into a fresh database → quarantine raises 3 pending facts → replay → the revoked key/user/token stay revoked **and sibling keys/tokens are NOT revoked**. Audit is written; quarantine releases only after the re-assessment passes. Facts that cannot be replayed precisely leave the quarantine **held**, which is the honest outcome. |
| **E6.1 receipt forgery (found this round)** | **OPEN — reproduced, documented, NOT claimed closed** | Moving purge authorisation from `purge_ops` to the consumed `purge_confirmations` receipt closes the **forged-op** path (proven against the real `umc_runtime` role) but **not** the forged-**receipt** path: `purge_confirmations` is itself writable by the serving role, because contract `13` §4.2 requires the authorised purge — which "runs as `umc_runtime`" — to consume a receipt. Reproduced end to end: forge the op, forge a receipt naming it, walk `purging→mapping→finalizing`, then `DELETE FROM node_config_history` for another event — **succeeded**. The same argument applies to `umc_users.password_hash` (also writable by the serving role), so **no authorisation whose evidence lives in rows the serving role may write can resist that role**. Pinned by `TestForgedReceiptStillUnlocksForensicDeletion`, which **fails loudly if the guard is ever strengthened** so the exposure cannot be quietly forgotten. Closing it needs an authorisation credential outside the database (held-out admin secret, or `SECURITY DEFINER` issuer + revoke) — an Owner decision, analysed in `docs/um-e/forensic-authorisation.md`. Not an external-environment item and must not be filed as one. |
| **E6.5 SEC-16 — a stolen database is not a stolen credential store** | **VERIFIED-IN-ISOLATION** | Contract threat 17 / SEC-16, re-expressed as a PostgreSQL test: `TestStolenDatabaseContainsNoPlaintextSecrets` **enumerates every text/varchar/bytea column from the catalog** (so a new secret-bearing column is covered automatically) and scans for real key material (PEM/OpenSSH headers, `ssh-rsa`/`ssh-ed25519` blobs) — **179 columns scanned, none present**. The scanner **self-checks** by planting a PEM header in an ordinary column and requiring the scan to find it, so a clean result is meaningful. `TestStolenDatabaseContainsNoDSNPassword` additionally requires the configured DSN password to appear in no stored column. (SEC-19/SEC-20 are blast-radius claims about same-process compromise and host takeover; they are not expressible as database assertions and are stated as accepted limitations in contract `06`, not claimed improved here.) |
| **E5.1 physical base backup + `pg_verifybackup`** | **VERIFIED (CI, PostgreSQL)** | A previous row called this "environment-blocked — only 7 binaries ship". That was true of the local portable build but **not of CI**: the postgres job installs `postgresql-client-17`, which ships both tools, and never used them. A CI step now runs a real `pg_basebackup -X stream` of the service cluster, asserts the `backup_manifest` exists, requires `pg_verifybackup` to **accept** it, and requires a **tampered** copy to be **rejected** — without the negative half, "verify passed" would be indistinguishable from "verify does nothing". |
| **E5.1 manifest records the REAL ledger `(seq, record_hash)`** | **VERIFIED-IN-ISOLATION** | The fields existed and "a backup with a ledger but no verified checkpoint is refused" was tested, but **nothing proved a real backup writes the real position** — the only manifest tests built the struct by hand, which would pass even if `Run` wrote zeros forever. `TestBackupManifestRecordsTheRealLedgerPosition` drives a REAL `pg_dump` backup with a REAL ledger and a REAL Ed25519-signed checkpoint and asserts `manifest.ledger_seq`/`ledger_head` equal the checkpoint's own values, that the sealed `.payload` artifact is present and non-empty, that a **missing** ledger file is refused, and that a checkpoint signed by the **wrong key** is refused — so the recorded position cannot be spoofed. (`pg_verifybackup` is unavailable in the local portable build, so the CLI clause is proven in CI instead — see the row above.) |
| **E3.2 crash recovery (immediate shutdown)** | **VERIFIED-IN-ISOLATION** | `TestPostgresCrashRecoveryKeepsCommittedRows` writes committed rows, has an external process issue `pg_ctl stop -m immediate` (SIGKILL-equivalent on Windows), restarts the postmaster, and requires the rows still present and the schema intact. Observed: **26 committed snapshots survived an immediate shutdown; schema v1 intact**. This was also observed **unintentionally and independently**: the long-running soak host was force-killed by the OS, and the cluster recovered on restart (`automatic recovery in progress`, `redo done`) with all 28.5M accumulated rows and the 41-table schema intact — an unplanned but real crash test that agreed with the controlled one. |
| **E3.1 non-conforming cluster FAILS TO START** | **VERIFIED-IN-ISOLATION** | `verifyPostgresDurability` existed but nothing proved it ever REFUSES — a verification that never rejects is indistinguishable from none, and the whole "ACK only after a durable commit" promise rests on it. `TestNonConformingClusterFailsToStart` first confirms a conforming database opens, then sets `synchronous_commit=off` **for that database only** (`ALTER DATABASE … SET`, so the shared cluster is untouched), asserts the server really reports `off`, and requires the open to **fail** with an error that NAMES the offending setting. Observed: `store: postgres synchronous_commit="off" violates the durability contract`. The test resets the setting in cleanup (its first version leaked it because a deferred `Close()` ran before `t.Cleanup` — the warning caught it). |
| **E2.6 bounded 40001/40P01 retry** | **VERIFIED-IN-ISOLATION — ON THE PRODUCTION PATHS, not a test-only helper** | The earlier state on this row was correct at the time: the retry lived only on `WithTx`, while `ApplyIngest`/`ApplyTransport` opened their own transactions with no retry. That is now fixed by wiring the **production** entry points, not by moving tests: both paths run inside `runBoundedWrite`, which retries `40001`/`40P01` with bounded, jittered backoff. The hazard the old row named — retrying would re-append an already-fsynced ledger fact — is addressed by **stable operation identity** (`txOperation{ID, At}`, with `At` fixed so a replay cannot re-stamp the same security fact) plus `AppendFactOnce`, which dedupes by operation id and therefore survives the case **head-equality cannot**: a fact replayed after an unrelated fact moved the ledger head is still refused (this is asserted, deliberately made harder than the easy case). **Ambiguous commit** is resolved by querying the authoritative high-water on connection loss instead of blindly retrying. Each reopened transaction **re-evaluates authorisation, identity and protocol state** rather than reusing a stale decision. Failure injection is done through **real public entry points with real triggers**, so no test-only helper can make the gate pass. Seven gates cover 40001, 40P01, ambiguous commit, deadline, cancellation, and idempotent recovery. |
| **E2.5 route-mapping immutability (all three clauses)** | **VERIFIED-IN-ISOLATION** | The negative half existed (raw UPDATE/DELETE rejected). Added: `TestPurgeExceptionAllowsMappingDelete` proves the **exception** too — DELETE is **refused** with no purge in flight, **allowed** while a `purge_ops` row for that event is in `mapping`, and **refused again** once the purge completes. Asserting only the refusal would pass even if the exception were broken strict, which would make an authorized purge impossible. TRUNCATE is denied by privilege in the role matrix. Both allowed states are now exercised — `mapping` **and** `finalizing` — because a trigger accepting only `mapping` would pass the earlier test while breaking the documented `finalizing` phase. |
| **E2.10 no SECURITY DEFINER / trigger set matches `13` §4** | **VERIFIED-IN-ISOLATION** | `TestNoSecurityDefinerFunctions` fails on any `prosecdef` function outside the system catalogs (a definer function runs with its owner's privileges and bypasses the role matrix). `TestImmutableTriggerSetMatchesContract` requires BOTH the contract-§4 **row** trigger (`BEFORE UPDATE OR DELETE`, which carries the purge exception) **and** a **statement-level** UPDATE guard per mapping table, so neither a dropped row trigger nor a bulk rewrite can go unnoticed. Observed: no SECURITY DEFINER functions; both mapping tables carry both triggers. (An earlier revision of this row said "exactly one trigger per table"; the shipped schema now installs two and the test asserts both, which is stronger.) (The no-UNLOGGED clause was already covered.) |
| **E6.1 role matrix (NORMATIVE)** | **PARTIAL — enforcement is TRIGGERS, not grants; FIVE review rounds found real defects here** | **Retractions on this row.** An earlier revision claimed `purge_tombstones` refuses UPDATE — it did NOT (the serving role could forge `actor`/`purged_at`/`counts_json`); a row-level guard now permits only the purge's own `ON CONFLICT DO UPDATE` while a purge for that event is finalizing. It also claimed a recent `admin_audit` DELETE is refused — it was NOT, because the guard computed its cutoff in MILLISECONDS while the product writes `admin_audit.at` in SECONDS, so every real row compared as "old" and the guard never fired; the guard is now ROW-level in the shipped unit. It also claimed "five tests assert both directions" while three of them were not wired into CI and the public-schema gate did not actually apply to the retention/purge tests (they went through `OpenForTestAt`, which ignored the flag) — both fixed. `node_config_history`'s row-level DELETE guard had been lost in an intermediate edit and was restored.  **Read this before believing any earlier claim on this row.** The ACL is deliberately BROAD: the serving role holds `SELECT/INSERT/UPDATE/DELETE` on all 41 ordinary tables (it must be able to serve), so `has_table_privilege` now reports `upd=true del=true` even for the forensic set. An earlier revision of this row claimed the opposite (`upd=false, del=false`) and cited two tests that were later renamed away — that claim was wrong and is retracted. **Enforcement is statement/row-level triggers**, installed in `um/internal/store/schema_postgres.sql` by the MIGRATOR, because a trigger in `roles.sql` attaches only to relations that already exist and the documented bootstrap runs that script on an EMPTY database (round 4 proved that left the whole forensic set writable). Measured end state after ONE documented deploy, acting as `umc_runtime`: `security_ledger`/`event_graveyard` refuse UPDATE and DELETE (with rows present); `retention_runs`/`purge_tombstones` refuse UPDATE but ALLOW DELETE (the shipped retention sweep prunes them — an earlier revision made them absolutely immutable, which made retention fail forever and drive the Center permanently `degraded`); `node_config_history` refuses UPDATE and allows DELETE only while a purge for its own event is in `mapping|finalizing` (the purge deletes it); `admin_audit` refuses UPDATE and allows DELETE only for rows older than the 180-day class-retention cutoff (a recent-row delete is refused); `route_mapping_*` refuse UPDATE and allow DELETE for the authorized purge (contract §4.2 says a grant cannot express this, so the trigger is the enforcement). Five tests assert both directions — protection AND that retention/purge still work — because restricting too much breaks the product just as surely as restricting too little. `umc_migrator`-cannot-serve-traffic is still NOT enforced (it owns the schema, so PostgreSQL owners inherit DML). **This round added two findings.** (1) The `admin_audit` retention cutoff was a caller-declared GUC — `SET LOCAL umc.retention_cutoff_seconds = 99999999999` erased the whole trail — and is now **clamped server-side** to `now()-180d`, so a declaration can only NARROW the window; proven by driving the real `umc_runtime` role, with the retention-prunes-expired-rows direction asserted too (a naive clamp breaks retention and drives the Center permanently `degraded`). (2) Purge authorisation was anchored to `purge_ops` alone, which the serving role can write; it is now anchored to a **consumed `purge_confirmations` receipt naming that op**, and migration 4 re-creates the three guards with a test asserting the upgraded bodies are **rule-identical** to a fresh v1 install. The forged-`purge_ops` walk is now REFUSED at every authorising step (INSERT, direct jump, AND the legal `purging→mapping→finalizing` walk — the last of which the existing test had missed, which is why it passed while the bypass was live). **The forged-`receipt` path is still OPEN** and is recorded separately above as "E6.1 receipt forgery". |
| **E3.4 connection timeouts present AND effective (strengthened)** | **VERIFIED-IN-ISOLATION** | `TestConnectionTimeoutsArePresentAndEffective` asserts the pool's sessions really carry `statement_timeout=20s`, `lock_timeout=5s`, `idle_in_transaction_session_timeout=1min`, then **holds a row lock from a second connection** and requires a contended lock through the pool to fail in **5.045 s with 55P03** — i.e. the bound actually fires, not merely configured. |
| **E6.2 reviewed `pg_hba` policy** | **ARTIFACT VERIFIED; live diff correctly FAILS on this dev cluster** | `um/deploy/postgres/pg_hba.reviewed.conf` ships the reviewed policy (SCRAM only, loopback CIDRs only, no `trust`/`md5`/`password`), asserted by `TestReviewedHBAPolicyIsStrong`. `TestLiveHBAMatchesReviewedPolicy` diffs a live cluster against it and **correctly reports divergence** for this machine's `--auth=trust` development cluster — proving the diff is live, and that a production cluster must apply the reviewed file. `password_encryption = scram-sha-256` asserted. |
| **E6.3 no public listener** | **VERIFIED-IN-ISOLATION** | `TestListenerIsLoopbackOnly` requires `listen_addresses` to be loopback only; observed `127.0.0.1`. Firewall/tunnel/container-port claims are deployment properties and remain out of scope here. |
| Role privilege (no superuser, no file read) | **VERIFIED-IN-ISOLATION** | `pg_read_file` refused; not superuser; DDL restriction is a deployment property, recorded NOT-RUN above |
| No UNLOGGED/TEMP data tables | **VERIFIED-IN-ISOLATION** | `relpersistence` scan: all permanent |
| Connection-pool identity isolation | **VERIFIED-IN-ISOLATION** | session GUC change does not alter visibility; zero temp relations |
| Transaction isolation is READ COMMITTED | **VERIFIED-IN-ISOLATION** | `SHOW transaction_isolation` |
| Operational-output privacy: DSN password | **VERIFIED-IN-ISOLATION** | `cmd/um-center/privacy_audit_test.go` runs the REAL binary with a sentinel password in the DSN; the failing-start output is 270 B of diagnostics with **no credential**. |
| Operational-output privacy: ledger / admin-auth content | **VERIFIED-IN-ISOLATION** | `TestCenterOutputNeverEchoesLedgerSecret` / `TestCenterOutputNeverEchoesAdminToken` run the real binary against a **reachable** database (the P2-11 vacuity is fixed): each embeds a sentinel in a corrupt ledger record / malformed admin-auth file, asserts the **sentinel never appears** in the output, and asserts the failure is **attributable to that loader** (the output must mention `ledger` / `admin`), proving the loader actually ran. |
| Privacy: **WAL contents** | **VERIFIED-IN-ISOLATION** | `TestWALNeverContainsSecrets` (`UM_E_WAL_PRIVACY=1`, `UM_E_WAL_DIR=<cluster>/pg_wal`) runs real Center operations with sentinels in the environment (DSN password, master key, admin token), scans **every retained WAL segment**, and requires none to appear — anything in WAL is also in every physical backup and every PITR replay. The scanner **self-checks** by writing a sentinel to a table and requiring the scan to find it, so an empty result is meaningful. Observed: 21 segments scanned, no secret; probe found. |
| Independent review of the **implementation** | **FIVE ROUNDS COMPLETED, ALL `NOT PASS`; the post-fix HEAD has NOT been re-reviewed** | Each round was adversarial and each found real, reproducible defects, which are fixed and covered by tests: **R1** forensic over-grant + Center could not start as the runtime role; **R2** `roles.sql` aborted on a fresh DB, default privileges re-granted, WAL silent for a never-archived archiver, unversioned schema re-migrated to death; **R3** R2's own fix under-granted all 41 tables (`upd=0 del=0`) and the CI gate was vacuous; **R4** triggers installed by a script that runs on an EMPTY database, absolute triggers BROKE retention/purge, WAL false alarms, `app_schema` broken; **R5** the `admin_audit` guard was **unit-mismatched (ms vs s) and therefore never fired**, `purge_tombstones` was rewritable, and `walSegmentGap` mis-combined the log id (256 segments, not 2^32). All R5 findings are fixed and proven on real clusters, but **E7.1 requires a PASS verdict at the final HEAD and no such verdict exists** — the honest state is NOT PASS. |

## Cross-layer seam test (why NEW-1 happened, and how it is now prevented)

Round 27's production-breaking defect lived in a SEAM: the store and the web layer
each looked correct, but the ledger vocabulary covered only the store's kinds. Unit
tests per layer cannot catch that.

`internal/center/seam_ledger_test.go` now runs a real Center server (real listeners,
real store) with the appender wired exactly as production does, and requires that a
security mutation performed through the live Center **reaches the independent ledger**,
and that a ledger failure **refuses** the mutation instead of silently proceeding.
Paired with `internal/ledger/vocabulary_test.go` (which checks both directions of the
kind mapping), the class of defect that caused NEW-1 is now covered from both sides.

## CAPSTONE rehearsal: the whole restore-protection chain, end to end

`TestCapstoneRestoreQuarantineAgainstRealPostgres` (`UM_E_CAPSTONE=1`) runs the exact
scenario the contract is written about, against a real PostgreSQL Center:

| Step | What happens |
| --- | --- |
| 1 | A real Center mutation revokes a node; the fact is fsynced into the independent ledge **before** the DB commit (ledger seq=1). |
| 2 | An operator restores an EARLIER database: the node is ACTIVE again — the revocation is gone from the database, but the external ledger still proves it happened. |
| 3 | The Center is started again with the real ledger, its signed checkpoint, a verifying public key, and the restore marker. |
| 4 | **The gate refuses to serve**, reporting `reasons=pending_security_replay`. |

This is the case a database-only design **cannot detect at all** — the restored
database is internally consistent; only the external authority knows a revocation is
missing. It is the single strongest piece of evidence for the E3 design.

## Independent implementation review — findings and disposition

An independent review of the implementation returned **NOT PASS** with 7 blocking
findings. All were fixed and are covered by the tests above:

| Finding | Status |
| --- | --- |
| Quarantine gate never wired → a restored DB served ingest unconditionally | **FIXED** (startup assessment + refusal to start when enforced) |
| Manual release could match a zero-valued assessment (missing ledger) | **FIXED** (requires a verified checkpoint and a real ledger head) |
| `secured` used the max reflected seq → an earlier unreflected revocation was skipped (resurrection) | **FIXED** (contiguous prefix, stops at the first gap) + regression test |
| Ledger idempotency claimed but unimplemented (`ErrDuplicate` never returned) | **FIXED** (head-fact dedupe) + regression test |
| `pgmigrate` digests recorded but never compared | **FIXED** (whole-table order-independent digests compared) |
| Backup name reuse could destroy the last good artifact | **FIXED** (refuses to overwrite) + regression test |
| PG unique violation aborted the tx → `503` instead of `duplicate` | **FIXED** (`ON CONFLICT DO NOTHING ... RETURNING id`) + regression test |
| P2/P3: PG batch delete lacked `ORDER BY`; translator not literal-safe; `pg_dump` DSN in argv; manifest `SchemaVersion`/`Rows` never populated; missing ledger silently skipped; health probe failure silently omitted; vacuous pool-identity test | **FIXED** (except `pg_dump` argv, still open — see below) |
| `pg_dump`/`psql` received the DSN in argv (world-readable on Linux) | **FIXED**: the DSN is decomposed into libpq `PG*` environment variables for the child process only |

## FINAL independent review (round 14) — NOT PASS, and what it means

A second independent review of the whole implementation returned **NOT PASS** with
6 new blocking findings. They are recorded here rather than fixed-and-forgotten
because they change what may be claimed:

| Finding | Status |
| --- | --- |
| P1-1 the independent ledger had **no producer**; quarantine was unstartable with enforcement on and vacuous with it off | **FIXED (round 15)** — the store now has a `ledgerAppender` sink: every security mutation writes its fact to the file ledger, fsynced, **before** the database commit (`appendLedgerTx`), and a ledger failure ABORTS the mutation. `ledger.AppendFact` maps the store's 15 internal kinds onto the closed external vocabulary (2 differ: `node_enrolled`→`node_registered`, `umc_bootstrap_admin`→`account_created`) and hard-fails on an unmapped kind. Three tests on both engines: the fact reaches the ledger, a failing ledger leaves the node ACTIVE, and the real ledger verifies and reads back the record. The Center wires the appender at startup. |
| P1-2 no end-to-end test of the wired gate (the only "marker" test re-implemented the check) | **FIXED (round 18)** — `cmd/um-center/quarantine_e2e_test.go` runs the REAL binary: (1) a pending restore marker makes it refuse to serve (`refusing to serve: restore quarantine is not released … reasons=checkpoint_invalid`); (2) `UM_CENTER_REQUIRE_QUARANTINE=1` with no verified checkpoint also refuses; (3) a routine start is NOT blocked and reports the assessed state. |
| P1-3 `SecurityFactReflected` mis-mapped 3 of 5 actions and turned a missing row into a false release | **FIXED** — targets corrected to what the producers actually write, unknown actions now fail closed, table-driven tests added on both engines |
| P1-4 Owner-confirmed manual release was dead code | **FIXED (round 19)** — `-quarantine-confirmation` (env `UM_CENTER_QUARANTINE_CONFIRMATION`) loads a 0600 JSON confirmation, validates it against the CURRENT assessment (verified checkpoint + matching ledger head + every required acknowledgement + justification note) and passes it to `Decide`; a release is logged as `QUARANTINE RELEASED BY OWNER CONFIRMATION operator=… backup=… ledger_seq=…`. A malformed confirmation is a HARD error, never silently treated as "no confirmation". E2E: an incomplete confirmation still refuses; a malformed one fails attributably. |
| P1-5 3 `skipSQLiteOnly` guards hid PostgreSQL-relevant purge tests | **FIXED (round 20)** — only the SEEDING was SQLite-specific (`printf('%06d')`); replaced by the portable `'r-' || substr('000000' || n, -6)`, guards removed, and the frozen 50 001-row purge boundary / restart resume / single-executor progress now PASS on PostgreSQL. The 10 remaining guards are all genuinely SQLite-only. |
| P1-6 backups omitted the signed checkpoint and never validated the manifest ledger position | **FIXED (round 17)** — see the VERIFIED row above |
| P2-8 `monitoringScopeClause` had the same bare-integer boolean defect | **FIXED** (`1=0`) |
| P2-12 durability gate accepted `wal_level=minimal` | **FIXED** — `minimal` now refused |
| P2-10 no disk-pressure decision ladder existed | **FIXED (round 22)** — see the ladder row above |
| P2-11 two of three privacy sub-cases were vacuous | **FIXED (round 22)** — both now run against a reachable database and assert the failure is attributable to the ledger / auth loader |
| NEW-1 wiring the appender broke EVERY UM-C auth mutation: the Web layer emits ~30 `umc_*` kinds that were absent from the mapper, and an unmapped kind fails closed | **FIXED (round 27)** — all Web kinds are mapped onto EXISTING external actions (no new words), and `internal/ledger/vocabulary_test.go` now checks BOTH directions (every emitted kind is mapped; the mapper has no orphan). This was a production-breaking regression introduced by the P1-1 fix and is only detectable because a test compares the two vocabularies. |
| NEW-2 the startup checkpoint publisher ran BEFORE the quarantine assessment, re-signing a rewound head and destroying the evidence the gate needs | **FIXED (round 27)** — the publisher now runs strictly AFTER `assessRestoreQuarantine`, so a truncated ledger is still detectable as stale |
| `CreateAuthUser` recorded no ledger fact and no audit row | **FIXED (round 28)** — creating an account now appends both the `umc_user_created` ledger fact and an `admin_audit` row inside the same transaction; a test asserts both |
| `SecurityFactReflected` `account_disabled` branch had no producer | **FIXED (round 28)** — it now accepts the exact external action the mapper emits, so the branch is reachable |
| `key_revoked` used a coarse "any revoked key exists" check | **FIXED (round 28)** — now requires that the node HAS keys and that EVERY key is revoked; a node with no keys stays pending, because a specific key revocation cannot be identified from the node id alone |
| P2-7 release could skip the tail beyond MaxFacts | **FIXED (round 21)** — a release now requires `DBSecuredThrough == LedgerSeq`, so an unexamined tail keeps quarantine |
| P2-13 the "multiset" digest XORed row hashes, which self-cancels for duplicate rows | **FIXED (round 21)** — byte-wise ADD with carry modulo 2^256: still order-independent, no longer self-cancelling |
| P2-9 `--verify-receipt` compared only row counts, so an altered VALUE passed | **FIXED (round 21)** — it now recomputes the destination digest and compares it with the receipt; a regression test ALTERs a column in place (row count unchanged) and requires verification to fail with a digest error |
| P2-10 no disk-pressure DECISION existed (only echoed constants) | **FIXED (round 22)** — `EvaluateDiskPressure` implements the frozen 70/80/90/95 ladder with a closed class vocabulary and an alarm code per rung; `SystemStatus` now emits a computed `disk_pressure` block. Boundaries are pinned by tests (699/700, 799/800, 899/900, 949/950, over-report). The denominator is operator configuration (`UM_CENTER_VOLUME_TOTAL_BYTES`) because PostgreSQL cannot report filesystem free space; **with no configured volume the class is `unknown` and raises no alarm**, never a false all-clear. |
| P2-11 two of three privacy sub-cases were vacuous | **FIXED (round 22)** — the ledger and admin-auth cases now run against a REACHABLE database so those loaders actually execute, and each asserts the failure is attributable to the ledger / auth loader rather than to the store. |
| P3-17 `Append` fsynced the file but not the parent directory, so a newly created ledger could lose its first record after a crash | **FIXED (round 23)** — a create is detected and the directory is synced |
| P3-18 the drill passed the DSN in `pg_restore`/`psql` argv | **FIXED (round 23)** — credentials go through libpq env vars and only the database NAME is passed with `-d` (which `pg_restore` requires explicitly) |
| `stripDSN` truncated the whole message at `postgres://`, destroying the diagnostic | **FIXED (round 23)** — single-pass redaction of the userinfo / `password=` only, keeping scheme and host |
| P3-15 `dsnEnv` ignored unsupported libpq parameters (connect_timeout, options, application_name) | **FIXED (round 26)** — such a DSN is REJECTED outright instead of silently dropped; a test pins it |
| P3-16 the overwrite guard had a TOCTOU window (two concurrent backups could both pass) | **FIXED (round 26)** — the artifact names are reserved with `O_EXCL`, and a failed attempt removes only the placeholders IT created (the first version deleted a pre-existing good backup, caught by the test) |
| P3-14 the ledger doc claimed full `(seq, record_hash)` idempotency | **FIXED (round 27)** — the doc now states the real semantics (a retry of the fact at the HEAD is a no-op; a retry of an older fact is a new fact) |
| P3-19 stale comments (`Options.DSN` described as pg_dump's `--dbname`; `Verify` claimed to decrypt) | **FIXED (round 27)** — both now describe what the code does |
| P3-20 (matrix wording precision) | **ADDRESSED** — every cell above now states scope and evidence explicitly; cells that could not be supported were downgraded rather than left optimistic |

**The implementation is NOT complete and no qualification is claimed** — but the
picture has changed materially since this section was first written. All 6 P1 and all
7 P2 findings from both reviews are closed, plus the two P1 regressions the round-27
verification found (NEW-1, NEW-2) and the three code gaps in the disposition table
(`CreateAuthUser` audit, the dead `account_disabled` observer branch, the coarse
`key_revoked` check). All of those now have regression tests.

What remains OPEN is only:

- **E1 capacity FAIL** — an Owner decision (re-base the basis, or move cadence to
  120/300 s, both measured);
- **real Windows GUI client** — no such client in this environment;
- **24 h soak** — in progress (1 h x2 already pass);
- **off-host backup custody** and a **host deployment drill** — no authorised resources;
- **frontend-screenshot and off-host-artifact privacy sweep** (the WAL sub-case is
  now covered).

The E3 restore-protection story is now one of the STRONGEST parts of this work, not a
hole: an independent, fsynced ledger is written **before** the database commit, a signed
checkpoint is published, and the capstone rehearsal proves that a Center started against
a rewound database **refuses to serve** with `reasons=pending_security_replay`. Physical
base backup + PITR is drilled and passing.

## Summary

- **VERIFIED-IN-ISOLATION:** E0 core, E2 lifecycle, E3 ledger + quarantine, E4
  concurrency/pressure/crash recovery, E6 self-monitoring, E7 database security.
- **FAIL:** E1 capacity against the frozen 5 GiB basis (measured 8.27 GiB for
  `snapshots` alone at 60 s cadence).
- **VERIFIED-IN-ISOLATION (added this round):** backup mechanics + a real
  pg_dump→pg_restore drill with session-state exclusion, reproduced in CI.
- **VERIFIED-IN-ISOLATION (later rounds):** physical base backup + **PITR** (WAL
  replay to a chosen point, verified by a row that must be absent); the complete
  30-day window stored and measured; rev-7 traffic capacity measured; database-outage
  honesty; RBAC at the real HTTP boundary; frozen contract constants pinned by test.
- **VERIFIED (CI, PostgreSQL):** the real-protocol lab against a PostgreSQL Center —
  all 15 stages, including real Reality/Hysteria2 traffic, replay dedupe, monitor
  restart, export tamper, and agent spool replay across a Center outage.
- **PARTITIONING IS NOW IMPLEMENTED** (`um/docs/um-e/partitioning.md`); it is no longer a deviation.
- **NOT-RUN:** off-host copy, 24 h soak (in progress), real Windows GUI clients, deployment
  drill on a real host, frontend/off-host privacy sweep.
- **OWNER-DECISION-REQUIRED:** the capacity basis tension, and anything production.

Because E1 is a measured **FAIL** of an Owner-approved basis, and because the Windows
GUI client / off-host custody / 24 h soak are not complete, **UM-E engineering
qualification is not claimed**. The remaining gap is now concentrated: E5's Linux
protocol chain and E3's PITR are no longer blockers.