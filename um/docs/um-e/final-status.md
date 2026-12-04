# UM-E — Final status: what is proven, and the gates that are not

**Bound to implementation HEAD `ca85f007` (the last commit that changed CODE; gate results observed before it cannot be claimed for it)** (contract 14 §9). Where this page and the acceptance matrix disagree, the matrix wins. The previous binding, `77a5fda4`, is superseded by three commits produced by running the whole regression rather than by review: `0e3dc637` (the independent review's ten findings, fixed rather than recorded), `b0da3afa` (the privilege matrix is owner-only to re-apply, `retention_runs` lost its serving `DELETE`, and the System page stopped calling `pg_database_size`) and `ca85f007` (one bounded size measurement, so no surface can report a timeout as 0). The second changed the matrix, so every E6.1 figure below is observed at or after `b0da3afa`.

Recorded at implementation HEAD (see PR #140; this document is re-bound at the final
HEAD). This is the document to read first: it states what is proven, what is not, and
why qualification is not claimed.

## Proven, with gate evidence

Every item below has a **passing, reproducible gate** recorded in
`evidence-pack.md` and the acceptance matrix.

| Area | Evidence |
| --- | --- |
| **E0 — PostgreSQL Center migration** | Full harness-ported suite green on PostgreSQL **and** on SQLite with the same code. Six PostgreSQL-only defects found by running and fixed. Durability asserted fail-closed at startup. DB-enforced identity uniqueness and append-only triggers. Offline v17 migration verified end to end (source SHA-256 unchanged, type-tagged digests, revoked node stays revoked, consumed recovery code stays consumed, sequences resynced, non-empty destination refused). |
| **E2 — frozen constants pinned** | All eight retention constants (30 d active, 30 d archive tail, 24 h nonce, 8 d report dedupe, 30 d activity, 180 d audit, 180 d tombstone, 50 000 batch), the quota set and the **amended 32 GiB / 64 GiB** planning basis are **pinned by test** so a refactor cannot silently drift from the frozen contract. The all-events node quota is asserted to be one of the contract's TIERS (250 on ≥60 GB or 150 on 40 GB — this build ships the conservative 150 tier, which is a contracted value, not a deviation). |
| **E2 — policy-B archive window, pinned precisely** | The four separate rules in `05` §1 are now pinned by test, including the two that are easiest to get wrong: the deletion predicate is `< cutoff` (**boundary rows survive**), and **destroying a node never shortens retention** while its event is active (a negative requirement). Rows already expired at archive time are pruned immediately, so archiving does not resurrect or double history. |
| **E2 — retention / maintenance** | Policy-B lifecycle proven (active 45 d deleted, 5 d kept, archived in-window kept, out-of-window pruned). Interruption → `degraded` → resume → complete. ANALYZE / VACUUM / dead-tuple reporting. Disk-pressure **measurement** and a **decision ladder** on the contract's own 70/80/90/95 thresholds, whose *behaviour at each rung was replaced* by the E2 amendment: **70 %** warn and report the binding volume, **80 %** run already-due retention and pause optional large reads plus the optional auth-state housekeeping sweep, **90 %** refuse new nodes/archiving and show degraded mode (this build has no rebuildable derived dataset, so there is nothing further to pause and no flag pretending otherwise), **95 %** refuse ingest retryably before any transaction opens. The earlier wording of this row described the destructive rungs (`metric-granularity degradation`, `stop client summaries`, `emergency latest-only`) as the shipped behaviour; those three are **gone**, and `TestNoRungReducesPrecisionOrDeletesData` fails if one returns under any name. Specification: `docs/um/um-127/17-e2-disk-pressure-amendment.md`. |
| **E3 — backup / restore / ledger / quarantine** | Backup with SHA-256 manifest, AES-256-GCM sealing, atomic O_EXCL publication, verified signed checkpoint inside the artifact and a manifest position **derived from that checkpoint**. Real `pg_dump → pg_restore` drill reproduces the data and **excludes session/CSRF state** (`sessions 1→0`). Independent ledger is genuinely produced (fsync **before** the DB commit; a ledger failure aborts the mutation); a signed checkpoint is published; the vocabulary covers **both** the store and the web layer (bidirectional test). Restore-quarantine refuses to serve a rewound database. |
| **E3 — the decisive rehearsal** | `TestCapstoneRestoreQuarantineAgainstRealPostgres`: real Center revokes a node → database restored to the pre-revocation state → the restarted Center **refuses to serve** with `reasons=pending_security_replay`. A database-only design cannot detect this state. |
| **E4 — durable ACK in isolation** | A mutation whose ACK was returned is still present after the database is **reopened** — asserted for payload data AND for a security fact (revocation), with exactly one row (idempotent durable write). This isolates the promise "ACK ⇒ durable state" from the separate unclean-shutdown test. |
| **E4 — load / fault / soak** | Exactly-once concurrent ingest (288 rows, 288 duplicates, 0 lost). Ingest p99 **1.6 ms** under 6 concurrent readers with 0 pool waits and 0 deadlocks. Ambiguous-commit retry classified `duplicate` with 1 payload row. Unclean `pg_ctl stop` survived with **25 committed snapshots** intact. **1-hour soak run TWICE**: 1,358,337 and 1,366,770 commits, both **0 failures, 0 deadlocks, 0 pool waiters**, no latency trend. |
| **E6 — outage honesty** | A database outage is reported as an **explicit `database_unavailable` alarm** and the disk-pressure class becomes `unknown`, never a false `normal` (`TestSystemStatusAlarmsWhenDatabaseIsUnreachable`). |
| **E6 — self-monitoring** | Bounded `/api/v1/system/status` (platform-admin only): durability, pool, locks, dead tuples, autovacuum, retention, quarantine, closed alarm vocabulary, computed disk pressure. Proven not to leak DSN/password/SQL. |
| **E7 — RBAC at the HTTP boundary** | `/api/v1/system/status` is proven **platform-admin only over real HTTP** (real session + TOTP login per identity, separate cookie jars): a viewer and an event admin are both refused with 403/404 and no infrastructure fields in the body, while a platform admin receives the computed blocks. The service-layer test alone could not prove this — the role is resolved from a genuine login here. |
| **E7 — database security** | Injection surface (7 hostile values as data), `search_path` pinned, non-superuser runtime role, no UNLOGGED/TEMP tables, pool identity isolation, READ COMMITTED, **literal-safe** SQL translator (literals/dollar-quotes/comments never rewritten). |
| **Independent review** | **NOT PASS at the most recent HEAD.** An adversarial review at `f074e392` found **4 BLOCKERs** — runtime role over-granted on the forensic set; a role model that could not actually be deployed (startup always ran DDL the runtime role is denied, and `roles.sql` did not run as documented); E2.6's retry on a test-only path; E5.7's replay as dead code with a fact model that could not identify its target — plus 9 further findings. All are dispositioned and the blockers are fixed and re-proven, but **E7.1 requires a re-review at the final HEAD**, which has not happened yet. |

## NOT proven, and why

| Gate | Why it is not run | Nature |
| --- | --- | --- |
| **E1 capacity — rev-7 traffic** | **MEASURED (was NOT-RUN)**: 150 nodes x 2 inbounds x 96 buckets/day ⇒ **28,800 bucket rows/day** (150 nodes x 2 inbounds x 96 buckets), `traffic_observation_buckets` **657.4 B/row** ⇒ **0.53 GiB** over 30 days; the report/observation tables are **ring-bounded at 64/node** and do not grow. Traffic total **≈0.54 GiB** — ~15 % of the snapshot cost, so traffic is NOT the capacity risk. (An earlier revision of this figure, 0.19 GiB, was WRONG: its fixture wrote one report per four buckets and projected a ring table as growing.) |
| **E1 — FULL 30-day window stored and measured** | The complete planning window was stored, not projected: **3,240,000 snapshots / 3.68 GiB `snapshots` / 3.76 GiB whole database at 120 s**, all rows present, ingest 36m22s. **120 s fits the 5 GiB basis by measurement.** The earlier 1-day projection (3.69 GiB) was accurate to ~0.3 %. |
| **E1 capacity** | **MEASURED ON THE SHIPPED PARTITIONED SCHEMA, against the amended basis.** 150 nodes × 30 s × 8 inbounds × 2 epochs, 10 days seeded and measured, 210 physical relations: **13.634 GiB measured** ⇒ **37.478 GiB active at 30 days = 117 % of the 32 GiB basis**, and **74.956 GiB combined = 117 % of 64 GiB**. The **60 s default fits at 25.73 GiB (80 %)**, derived by scaling only what actually scales (the snapshot rate and the two-thirds of the dedupe tables that are snapshot-driven). Per-node cost **0.1716 GiB @60 s / 0.2499 GiB @30 s**, so the frozen basis holds for **≈80 of 150 nodes at 30 s**. Nothing was re-based to make this pass. `snapshots` **1,854.7 B/row**, metrics **1,559.4 B/row**, buckets **616.5 B/row**; MVCC bloat is not a factor (**1 dead tuple** at measurement). Record: `um/docs/um-e/e1-post-partition-acceptance.md`. | **MEASURED — PASS at the default, EXCEEDS at fleet-wide 30 s** |
| **E5 — real-protocol lab against a PostgreSQL Center (CI)** | **VERIFIED in CI.** A new job `real-protocol-traffic-lab-postgres` runs the real chain — sing-box Reality + Hysteria2 listeners, the Python monitor export, the real Go agent, and a real `um-center` — against a `postgres:17.8` service, with **no SQLite fallback**, and verifies the stored traffic rows through `psql`. It **passes**, and because the lab stops at the first failed stage, a green run means **all 15 stages** passed against PostgreSQL: `default-disabled`, `agent-version-gate`, `main-path`, `center-query`, `monitor-restart`, `singbox-reset`, `export-tamper`, `replay-duplicate`, `agent-center-spool`, `config-source`, `allowlist-change`, `connection-shapes`, `concurrent-protocols`, `monitor-after-traffic`, `final-verification`. This closed the actual E5 blocker: the pre-existing "real-protocol" job had been passing `-db <path>` with `UM_CENTER_ALLOW_SQLITE_RUNTIME=1`, i.e. it was exercising the **retired SQLite runtime** the whole time. |
| **E5 — Windows local probe (recorded, not a gate)** | On Windows, real `sing-box 1.14.5` runs, generates a Reality key pair, validates a Hysteria2 config and **actually starts the inbound** (`udp server started at 127.0.0.1:18443`). This proves the path is tractable locally but does NOT satisfy the gate — see below. (Portable detail: Hysteria2 is UDP, so a TCP port probe reports closed while it runs.) |
| **E5 real Windows GUI client (Clash Verge Rev / Mihomo)** | No real client/GUI available in this environment. The Windows *service* contract (SCM/DPAPI/R1) is covered by `windows-service-r1-lab`; the GUI client is not. | **Environment** |
| **WAL archiving / PITR** | **RESOLVED — drilled and PASSING.** The earlier "no `pg_basebackup` ⇒ cannot drill" conclusion was **wrong**: `pg_backup_start` / `pg_backup_stop` / `pg_switch_wal` are present, and continuous archiving works with `archive_mode=on`. `um/deploy/lab/pitr_drill.py` performs the full chain on an isolated cluster and **passes**: base backup taken, WAL archived, cluster destroyed uncleanly, backup restored, WAL replayed to a recorded LSN, and the state asserted — **rows inside the backup present, the row written before the target present, and the row written AFTER the target absent**, with the cluster promoted. | **VERIFIED-IN-ISOLATION** |
| **24-hour soak** | Only 1-hour runs were performed (twice). 24 h was not reached. | **Time budget** |
| **Partitioning — NORMATIVE, NOW IMPLEMENTED** | **IMPLEMENTED + VERIFIED-IN-ISOLATION.** Migration 2 converts `snapshots`, `report_metrics`, `report_event_reports`, `report_events`, `traffic_observation_reports` and `traffic_observations` to monthly UTC range partitions on `collected_at`, for a fresh database and for a populated one through the same statements. The three FKs partitioning makes unenforceable are dropped and replaced by the recorded downgrade (`14` §3.3) plus `PartitionIntegrityQuery`, which has its own detector test. A missing partition **fails closed** (SQLSTATE 23514, nothing stored, no DEFAULT partition to absorb it). The §13.2 drop guard refuses a partition that still holds a row inside the window, an archived event inside its `T+30 d` tail, or an event with a purge in flight, and every permitted drop writes an `admin_audit` row and a `retention_runs` row. DDL is migrator-only (`cmd/um-pg-maintain`); the runtime cannot create or drop a partition. Eight gates pass on PostgreSQL 17.8 — see `um/docs/um-e/partitioning.md`. |
| **CLI tests (`cmd/um-center/{admin,auth}_cli_test.go`, `cmd/um-agent/status_test.go`) on PostgreSQL** | Attempted and **reverted deliberately**. The CLI itself is already engine-aware (`store.Open` dispatches on the DSN), so the production path IS covered elsewhere. Porting the *tests* needs the assertion side and the CLI process to open the **same** PostgreSQL schema: the test harness isolates each test in a private schema (`OpenForTestAt`), while the CLI connects with a plain DSN and therefore lands in the default `search_path`. Making them agree requires passing a schema-scoped DSN (or a `search_path` option) into the CLI — a real change to the CLI's test surface, not a one-line port. The CLI behaviour it asserts (bootstrap/recovery/key-init/master-key mismatch) is already exercised on PostgreSQL through `internal/web` and `internal/store`. Recorded so this is not re-attempted blindly. |
| **Host install / upgrade / rollback drill; off-host backup custody** | No production host and no remote destination are authorised (PRODUCTION HOLD; no paid/remote resource). | **Owner boundary** |
| **Partitioning — three consumers that still assumed "a table is relkind 'r'"** | **FOUND AND FIXED, all three by CI rather than review.** Making six tables partitioned parents changed what the catalog reports, and three pre-existing queries never learned it: (1) the public-schema test harness skipped partition materialisation, so the E6.1 gate failed on a correct schema; (2) `TableSizes` and four capacity measurements reported **0 bytes** for every partition component — `snapshots` printed `bytes=0 ⇒ 0.00 GiB`, so the E1 breakdown was quietly publishing a zero for the table it exists to measure; (3) the **backup manifest** (`snapshotShape`) recorded no row count at all for the six tables, i.e. the restore-verification record omitted exactly the data a restore most needs to compare. All three are fixed at `e483524f`, `7f2a15cc`, `77a5fda4`, and the third now has its own gate (`TestManifestRecordsPartitionedParents`) asserted in CI. Recorded here because the pattern is the lesson: a schema change with three silent consumers, none of which failed loudly — a zero and a missing row count both look like success. | **FIXED; earlier E1 figures restated** |

## The capacity decision — RESOLVED by Owner amendment

**The frozen 5 GiB active planning basis did not fit measured PostgreSQL cost, and
the Owner re-based it on 2026-12-03.** The analysis below is kept because it is the
evidence the decision rests on; the resolution is recorded after it.

- Measured: **1,370.1 bytes per snapshot row** (payload ≈ 807 B, so ≈ 45 % is per-row
  overhead), projecting to **8.27 GiB** for `snapshots` alone at the contract's 60 s
  planning cadence.
- Ruled out by measurement: heap fillfactor, TOAST tuning, narrower identity columns,
  dropping the unique index — the best of these leaves **5.27 GiB**.
- **Cadence is the only lever that closes the gap**: at **300 s** the same table
  projects to **≈1.65 GiB**, comfortably inside 5 GiB.

The options were therefore genuinely narrow, and **quantified per cadence** in
`e1-capacity-decision.md`:

| Cadence | Total projection | vs 5 GiB |
| --- | --- | --- |
| 30 s | 17.86 GiB | FAIL |
| **60 s (planning default)** | **8.93 GiB** | **FAIL** |
| **120 s** | **4.46 GiB** | **PASS** |
| **300 s (contract max)** | **1.79 GiB** | **PASS** |

1. **Option A — re-base the basis** to ~9 GiB active / ~18 GiB overlap (keeps 60 s).
   Changes an Owner-approved number.
2. **Option B — set production cadence to 120 s (or 300 s).** The contract already
   allows 30–300 s (`04` rev-7 L486), so this needs **no contract change at all** and
   passes the existing 5 GiB basis with headroom. **Recommended: 120 s.**
3. Option C — re-scope payload/retention (weakens a contract; not recommended).

**Resolution (Owner Decision A, 2026-12-03).** The Owner rejected forcing the
default cadence to 120 s merely to fit a number written for SQLite, and amended the
PostgreSQL planning budget to **32 GiB active / 64 GiB active+archive**, with 60 s
default, 30 s for high-frequency events, the 30–300 s legal range unchanged, 150
global / 100 per-event nodes unchanged, 30 d active + `T+30 d` policy-B tail
unchanged. The amendment is
`docs/um/um-127/15-postgresql-capacity-amendment.md`; it also withdraws the 40 GB
disk assumption for PostgreSQL (it cannot hold 64 GiB plus two local backups),
re-points the historical 24 GB SQLite→PG trigger, and fixes the capacity accounting
basis so a later E1 run is checkable.

**This is a budget, not a result.** E1 remains **NOT PASS** until measured on the
partitioned schema at the amended shape (§6 of the amendment). A constant change is
not a capacity claim, and no PR may describe it as one.

## Boundary state (unchanged)

PRODUCTION HOLD · R1 HOLD · `singbox_api` DISABLED · P1-10 FAIL / NOT PROVEN ·
no UM-F/G1/G2/H · frozen rev-5/6/7 and `contracts/v1` untouched (verified: no `docs/`
diff) · no production resources · #48 not reopened · #127 open ·
PR #139 merged (`51ceef37`) · PR #140 **Draft**, not to be merged without a separate
Owner authorisation.

## Verdict

**UM-E engineering qualification is NOT claimed.** What IS established: the PostgreSQL
Center migrates and serves; the Linux protocol chain is verified against a PostgreSQL Center
in CI; physical backup and PITR are drilled; and a large set of database-level gates are
proven in isolation (see the acceptance matrix, which is the authoritative per-gate record —
this page is a summary and where it disagrees with the matrix, THE MATRIX WINS).

An independent review at `f074e392` judged gate **E7.1 NOT PASS** and found 4 blockers plus 9
further findings. All 13 are dispositioned in the matrix; the blockers are fixed and
re-proven. An earlier revision of this page said the review was "done and evidenced" /
"all closed" — that was wrong, and the contradictory matrix row was the correct one.

Two of those four blockers were **corrected downward to NOT MET** at the time and are now
**fixed on the production paths and re-proven**: E2.6 (bounded retry where ingest actually
runs) and E5.7 (replay that can name its target). The correction is kept in this document
rather than erased, because the sequence matters: a claim was overstated, an independent
review caught it, and the fix was then made — not the claim quietly restored.

What remains open:

- **E1 capacity is a budget, not a measurement.** The basis is amended (32/64 GiB,
  60 s default) but **no run exists at the amended shape on the partitioned schema**.
  Until §6 of `15-postgresql-capacity-amendment.md` is executed, E1 is
  `BASIS AMENDED / NOT MEASURED`.
- **E2.6 — production transaction retry: NOW MET (this round).** The bounded
  40001/40P01 loop is now wired into the **production** entry points (`ApplyIngest`,
  `ApplyTransport`) through `runBoundedWrite`, with a **stable operation identity**
  (`txOperation{ID,At}`), `AppendFactOnce` ledger dedupe that survives a moved head,
  and ambiguous-commit resolution against the authoritative high-water rather than a
  blind retry. Failure injection runs through the real public entry points with real
  triggers, so no test-only helper can make it pass. This row previously said NOT MET
  and was correct at that time.
- **E5.7 — security-ledger replay: NOW MET, precisely scoped.** A callable replay
  exists and is wired into the quarantine `assess → replay → RE-ASSESS` flow, with a
  **versioned, precise fact target** (`v2|key=<id>|node=<id>`, `v2|event=<id>|token=<hash>`),
  a durable high-water (`security_replay_state`, migration 3) and stable operation
  identity. **v1 facts that cannot name their target are REFUSED**, not replayed
  imprecisely, so the earlier objection — a replay would have revoked every key of a
  node or every token of an event — no longer applies. Proven by a real
  `pg_dump` → mutations → `pg_restore` → quarantine → replay drill in which revoked
  credentials stay revoked and **sibling keys/tokens are not touched**.
- **E2 — disk-pressure enforcement: CLOSED (E2 amendment).** The ladder is now measured,
  non-destructive and wired to four real call paths. **Measurement** is the filesystem
  (`statfs` `Bavail` / `GetDiskFreeSpaceEx` `freeBytesAvailableToCaller`), deduplicated by
  volume, sampled on a bounded interval — not `pg_database_size` over a configured constant,
  which ignored the WAL, ledger, backup target and maintenance workspace that share the volume.
  **The 80 % and 90 % rungs are no longer an open deviation**: the old behaviours
  (`degrade_granularity`, `stop_client_summaries`, `emergency_latest_only`) were *removed*, not
  deferred, because they destroyed already-collected data and left no trace that they had.
  Replaced with: due retention runs promptly, optional large reads and the payload-byte estimate
  pause (reported as paused, never as empty), the optional auth-state housekeeping sweep is
  deferred, enrolment and archiving are refused, and at 95 %
  ingest is refused retryably before any transaction opens. Hysteresis (3 points) prevents
  flapping at a boundary. An unmeasurable volume is `unknown` with a controlled protection state
  and an alarm — never `normal`, and never an outage. **Every flag has a reader**: an independent
  review found two that did not, one was wired to a real caller (`RunOptionalAuthCleanup`) and the
  other (`pause_derived_work`) was removed rather than left as a claim the System page would make
  and the code would not honour. **A partial measurement is not a measurement**: one unreadable
  path makes the effective class `unknown` — the path that failed may be the fullest volume —
  while the measured percentage and any refusal already earned are still reported and applied;
  a path that does not exist yet is measured through its nearest existing ancestor. A Center with
  no configured paths refuses to start. The System page's database-size figure also stopped using
  `pg_database_size()`: that query stats every file in the directory, took **18 s** on a database
  holding 26,462 relation files and exceeded the pool's `statement_timeout`, so the page returned
  an error instead of a number. It is now a catalogue-bounded sum (within 2 % of the exact figure,
  WAL excluded from both), documented as relation storage.
  See `docs/um/um-127/17-e2-disk-pressure-amendment.md`.
- **E6.1 — role/forensic integrity: CLOSED (E6.1 amendment).** The exposure recorded here was
  that `purge_confirmations` was writable by the serving role, so a forged receipt unlocked
  forensic deletion. Protecting the receipt alone would not have closed it: the same credential
  could rewrite `umc_users.password_hash`, mint a session or add a scope and obtain a *genuine*
  receipt through the product's own handshake. The authorisation chain is now closed end to end
  by a **separate database role** (`umc_security`) with its own credentials, held outside the
  database, used only by the security operations that decide deletion. `umc_runtime` holds a
  per-table, per-operation privilege matrix instead of blanket DML; the two roles are not members
  of each other, so `SET ROLE` cannot collapse the boundary. The reproduced attack chain is now a
  **real-refusal regression gate** (`TestForgedReceiptIsRefused`,
  `TestForgedPurgeStateCannotUnlockForensicDeletion`, `TestServingRoleCannotForgeAnIdentity`),
  and legitimate preview → confirmation → durable purge, retention and the whole product still
  work on the split pools (`TestSplitPoolsServeTheWholeProduct`). The split is **verified on the
  live connections at startup**, not inferred from configuration: a security credential that is
  configured but unreadable is a startup error, a serving pool on `umc_runtime` with no security
  pool is refused (it would start and then fail every login with SQLSTATE 42501), and the same
  role on both pools is refused as the split on paper only
  (`TestUnreadableSecurityCredentialRefusesToStart`, `TestSameRoleOnBothPoolsIsRefused`). `DELETE`
  on `admin_audit` and on `retention_runs` belongs to the security role, which is where the
  180-day sweep and the retention sweep run; an earlier revision of the matrix granted both to the
  serving role too, contradicting the forensic contract and leaving the record of what retention
  did erasable by the credential it is meant to constrain. **The matrix re-apply is owner-only**:
  `REVOKE` may only be issued by a table's owner, so the re-apply renders only the relations the
  connecting login owns and names the rest — before that rule a Center starting as `umc_runtime`
  (which owns nothing) aborted on statement 13 of 161 with SQLSTATE 42501 on a database whose
  grants were already correct. A classified table that does not exist is still a hard error, so an
  incomplete schema cannot be reported as "privileges installed"
  (`TestRetentionAndPurgePathsStillWork`, `TestRouteMappingPurgeDeleteBelongsToTheSecurityRole`,
  `TestSplitPoolsServeTheWholeProduct`). See
  `docs/um/um-127/16-e61-privilege-boundary-amendment.md`.
- **real Windows GUI client** — not available in this environment.
- **24 h soak** — the 24 h run was attempted and **interrupted by the host after ~19 h**
  (≈14 GB / ≈28.53 M rows, crash recovery succeeded). Recorded honestly as
  **SOAK INTERRUPTED / CRASH RECOVERY PASS / 24H SOAK NOT PASS**; no cause is attributed
  to PostgreSQL. Two 1 h runs pass. The completion belongs to final release acceptance.
- **off-host backup custody, host deployment drill, full privacy audit** — need
  authorised resources.

**How the closing round was verified, including what did not run cleanly.** One full
`./internal/store` regression against a real PostgreSQL 17.8 cluster with both role
credentials, the migrator, the split pools and the matrix application enabled:
**188 PASS, 4 FAIL**. All four failures are `read journal_mode: context deadline exceeded`
— SQLite's own `PRAGMA` timing out at 60–750 s while opening a fresh temporary database —
and all four **pass individually in under a second each** when re-run on an idle host
(`TestB4MigrationReopenKeepsManagementState`, `TestMigrationNewerThanSupportedFailsClosed`,
`TestLegacyV1DatabaseIsMigratedWithoutSilentLoss`, `TestRestartPersistence`). They are
recorded as a **host I/O artifact, not a result**: this machine's filesystem stalled
repeatedly during the round (`could not open file … Permission denied` / `sharing
violation` from the server's own log, and one unclean server shutdown followed by 284 s of
crash recovery), and none of the four exercises the code this round changed. They are not
called PASS. Every gate named above was re-run with the final binary and passes.

The work therefore stops at:

**All three internal gates are closed and verified. §8's first verdict therefore applies
as soon as this branch is merged and main CI is green —
`UM-E POSTGRESQL ENGINEERING MERGED / CORE TECHNICAL GATES VERIFIED / FINAL RELEASE
EXTERNAL GATES REMAIN` — and it is not claimed anywhere before that.**

The three internal gates that blocked the merge are **closed**, each by the mechanism
the Owner specified rather than by re-scoping the gate:

- **E6.1 privilege boundary** — the authorisation chain is no longer writable by the
  serving credential. A separate `umc_security` role, a per-table per-operation grant
  matrix applied by the migrator, and a receipt-based purge guard replace the
  self-authorising design. `TestForgedReceiptIsRefused` is a real refusal gate now, not
  a record of a known exposure.
- **E2 disk pressure** — the three destructive rung behaviours were **replaced**, not
  deferred, and the ladder is wired to four serving paths plus startup. A Center that
  cannot measure its disk no longer serves while claiming health.
- **E1 capacity** — measured on the shipped partitioned schema at the worst-case legal
  shape. It **fails** the 32 GiB basis at fleet-wide 30 s (37.478 GiB) and **passes** at
  the 60 s default (25.73 GiB, 80 %). Both numbers are reported; neither was adjusted.

What remains is genuinely external and cannot be produced in this environment: the
completed 24 h soak (**SOAK INTERRUPTED / CRASH RECOVERY PASS / 24H SOAK NOT PASS**), a
real Windows Clash Verge Rev GUI/HA run, off-host backup custody, an actual production
deployment, the real R1 drill, and the final product acceptance. `singbox_api` stays
**DISABLED**, P1-10 stays **FAIL / NOT PROVEN**, UM-F stays **DEFERRED**, and the
production hold stands.

### What green CI still does not mean

At the merge commit every required workflow is `success` and the PR reports
`mergeStateStatus: CLEAN`. That is a statement about the code being *buildable and
consistently tested*, not a substitute for the external gates above. The distinction is
recorded here because the previous revision of this page used it to justify a blocked
merge; the same distinction now justifies a merge that is *complete as engineering* and
*incomplete as a release*.

Two gates that were open in the previous revision are worth naming because they were
closed by **measurement**, not by argument:

- **E1 at fleet-wide 30 s does not fit.** 37.478 GiB against a 32 GiB basis. The
  operational answer is a cadence cap (≈80 of 150 nodes at 30 s), not a bigger budget.
- **The 160 GiB disk is adequate at 60 s (131.0 GiB total) and does not fit at 30 s
  (160.1 GiB).** If fleet-wide 30 s is intended, the host class should be ≈192 GiB.
  That is a procurement note, not a contract change.

The round did close real work, and it is worth stating what changed relative to the previous
checkpoint: two production defects found by CI (`TableSizes` reporting 0 bytes for every
partition component; the backup manifest omitting all six partitioned tables from the
restore-verification record), one test-infrastructure defect, and a corrected set of published
capacity figures. Those went from *wrong and unnoticed* to *wrong and noticed, then fixed*, which
is the only direction available once a schema change has shipped.