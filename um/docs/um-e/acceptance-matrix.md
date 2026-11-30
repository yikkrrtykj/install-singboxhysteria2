# UM-E acceptance matrix — current gate status

Recorded at implementation HEAD (see PR #140; the matrix is re-bound at the final
HEAD). Contract baseline: PR #139 merged as `51ceef37`.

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
| Full Center behaviour matrix on PostgreSQL | **VERIFIED-IN-ISOLATION** | `go test ./...` green on PostgreSQL **and** on SQLite with the same code |
| Offline v17 → PostgreSQL migration | **VERIFIED-IN-ISOLATION** | `TestMigrationEndToEnd`: source SHA-256 unchanged, digests match, revoked node stays revoked, consumed recovery code stays consumed, epoch non-regression, sequences resynced, non-empty destination refused, receipt re-verified |
| Migration rollback classes exercised | **NOT-RUN** | documented in contract `14` §5; no drill yet |
| Concurrency / lock-order tests | **NOT-RUN** | contract `13` §6 ordering documented but not exercised under contention |

## E1 — capacity

| Gate | Status | Evidence |
| --- | --- | --- |
| Measurement harness | **IMPLEMENTED** | `TestPostgresCapacityMeasurement`, `TestPostgresCapacityBreakdown` |
| 30-day dataset measured (not projected) | **NOT-RUN** | 1 day measured, 30 days projected |
| Rev-7 traffic capacity measured | **NOT-RUN** | traffic tables empty in the run |
| Capacity within 5 GiB active basis | **FAIL** | measured **1,370.1 B/row**; 30 d @60 s × 150 nodes = **8.27 GiB** for `snapshots` alone (heap 7.06 + indexes 1.20) |
| Capacity PASS | **NOT CLAIMED** | — |

Breakdown recorded in `um/docs/um-e/e1-postgresql-capacity.md`: heap 7.06 GiB,
indexes 1.20 GiB, TOAST 0 (payload stays inline), TEXT identity columns ≈0.33 GiB
recoverable only via a **reviewed contract change**, and 300 s cadence would land
at ≈1.65 GiB.

## E2 — retention / archive / purge / disk pressure

| Gate | Status | Evidence |
| --- | --- | --- |
| Policy-B lifecycle (active 30 d, archive T+30 d tail) | **VERIFIED-IN-ISOLATION** | `TestPostgresRetentionPolicyB`: active 45 d deleted, active 5 d kept, archived in-window kept, out-of-window pruned |
| Bounded, resumable, idempotent batches | **VERIFIED-IN-ISOLATION** | `TestPostgresRetentionCrashResumable`: injected failure → `degraded` → resume → complete |
| Maintenance primitives | **VERIFIED-IN-ISOLATION** | `TestPostgresMaintenancePrimitives`: ANALYZE, VACUUM (ANALYZE), dead-tuple/bloat read |
| Disk-pressure decision surface | **VERIFIED-IN-ISOLATION** | `TestPostgresDiskPressureSurface` + `/api/v1/system/status` thresholds 70/80/90/95 |
| Real disk-full / WAL-archive-failure injection | **NOT-RUN** | needs an isolated volume; no production disk touched |
| Partition creation / drop guard | **NOT-RUN** | tables are not partitioned yet (see contract `11` §12/§13) |

## E3 — backup / restore / ledger / quarantine

| Gate | Status | Evidence |
| --- | --- | --- |
| Independent append-only ledger | **VERIFIED-IN-ISOLATION** | `internal/ledger` 12 tests: hash chain, fsync-before-commit ordering, Ed25519 checkpoint, latestness, tamper and truncation detection, closed vocabulary, no secrets |
| Center requires + verifies ledger at startup | **VERIFIED-IN-ISOLATION** | `-ledger` mandatory; `ledger.Open` replays the full chain; a broken chain refuses to start |
| Restore quarantine gate | **VERIFIED-IN-ISOLATION** | `internal/recovery` 9 tests: rewound DB stays quarantined, stale-but-valid ledger rejected, forged/absent checkpoint rejected, unreadable DB fails closed, manual release needs a complete head-matching confirmation |
| Backup mechanics (logical dump, SHA-256 manifest, AES-256-GCM sealing, atomic publish, keep 2 verified) | **VERIFIED-IN-ISOLATION** | `internal/backup` 8 contract tests + `TestBackupRestoreDrillPostgres`: 13.1 KiB artifact, verify re-passes, damaged artifact and wrong key both refused |
| Session/CSRF state excluded from backups | **VERIFIED-IN-ISOLATION** | drill: `umc_sessions` 1→**0** after restore while snapshots 40→40 and users 1→1 |
| Restore drill (real pg_dump → pg_restore) | **VERIFIED-IN-ISOLATION** | local: backup 390 ms, restore 439 ms, counts match; CI job reproduces it (backup 91 ms, restore 86 ms) on every run |
| WAL archiving / PITR | **NOT-RUN** | not implemented; documented as a separate, stricter mechanism |
| Off-host copy | **NOT-RUN** | no paid/remote resource authorized (Owner decision pending) |

## E4 — load / fault / soak

| Gate | Status | Evidence |
| --- | --- | --- |
| Exactly-once concurrent ingest | **VERIFIED-IN-ISOLATION** | 24 workers × 12 commits: 288 rows, 288 replays classified `duplicate`, **zero** duplicate rows; 3,528 tx/s; commit p50 1.1 ms / p95 13.1 ms / p99 149.7 ms |
| Ingest latency under query pressure | **VERIFIED-IN-ISOLATION** | ingest p50 0.6 ms / p95 1.4 ms / p99 1.6 ms with 6 concurrent monitoring readers; pool max 12, **0 waits, 0 deadlocks** |
| Ambiguous-commit recovery | **VERIFIED-IN-ISOLATION** | retry after lost ACK classified `duplicate`, payload rows stayed 1 |
| Unclean PostgreSQL shutdown | **VERIFIED-IN-ISOLATION** | `pg_ctl -m immediate stop`: **25 committed snapshots survived**, schema intact, writes resumed; WAL recovery log captured |
| 1-hour sustained load | **NOT-RUN** | not executed in this environment |
| 24-hour soak | **NOT-RUN** | not executed |
| Network / TLS / JWKS outage, clock rollback injection | **NOT-RUN** | partial coverage exists in the wire/REC suites |
| Agent spool / replay under Center outage | **NOT-RUN** for PostgreSQL | covered on SQLite only |

## E5 — real client qualification

| Gate | Status | Evidence |
| --- | --- | --- |
| Linux real Protocol (sing-box → Monitor → Export → Agent → Center) | **NOT-RUN** for PostgreSQL Center | existing `real-protocol-traffic-lab` runs against the **SQLite** compatibility Center |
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
| `search_path` pinning | **VERIFIED-IN-ISOLATION** | pinned to the Center schema; tables resolve there only |
| Role privilege (no superuser, no file read) | **VERIFIED-IN-ISOLATION** | `pg_read_file` refused; not superuser; DDL restriction is a deployment property, recorded NOT-RUN above |
| No UNLOGGED/TEMP data tables | **VERIFIED-IN-ISOLATION** | `relpersistence` scan: all permanent |
| Connection-pool identity isolation | **VERIFIED-IN-ISOLATION** | session GUC change does not alter visibility; zero temp relations |
| Transaction isolation is READ COMMITTED | **VERIFIED-IN-ISOLATION** | `SHOW transaction_isolation` |
| Full privacy audit (logs/screenshots/artifacts/WAL/backups) | **NOT-RUN** | secret scan over the tree is clean, but the contractual sentinel audit is not done |
| Independent review of the **implementation** | **IN PROGRESS** | reviewer run started; verdict not yet returned |

## Summary

- **VERIFIED-IN-ISOLATION:** E0 core, E2 lifecycle, E3 ledger + quarantine, E4
  concurrency/pressure/crash recovery, E6 self-monitoring, E7 database security.
- **FAIL:** E1 capacity against the frozen 5 GiB basis (measured 8.27 GiB for
  `snapshots` alone at 60 s cadence).
- **VERIFIED-IN-ISOLATION (added this round):** backup mechanics + a real
  pg_dump→pg_restore drill with session-state exclusion, reproduced in CI.
- **NOT-RUN:** partitioning, WAL archiving/PITR, off-host copy, 1 h/24 h soak,
  real Linux/Windows client against the PostgreSQL Center, deployment drill,
  full privacy audit, implementation review verdict.
- **OWNER-DECISION-REQUIRED:** the capacity basis tension, and anything production.

Because E1 is a measured **FAIL** of an Owner-approved basis and E5/E3's backup
path is NOT-RUN, **UM-E engineering qualification is not claimed**.