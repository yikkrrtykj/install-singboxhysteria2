# UM-127 11 — ADR-UM-005: PostgreSQL as the Center database

- **Status: `ACCEPTED-BY-OWNER-DIRECTIVE-2026-11-29`.** This is an architecture
  decision record, **not** an implementation, merge, deployment or production
  authorization. Every code, migration, capacity, backup and cutover item named
  here is a contract that still requires its own reviewed PR and the E0–E7
  evidence defined in [14-postgresql-migration-and-acceptance-matrix.md](14-postgresql-migration-and-acceptance-matrix.md).
- **Decision date:** 2026-11-29 (Europe/Istanbul). **Record:** [12-postgresql-owner-decisions.md](12-postgresql-owner-decisions.md).
- **Binding baseline:** this worktree, branch `docs/um-127-postgresql-architecture`, a
  `git worktree` of `yikkrrtykj/install-singboxhysteria2` at `main` **`52939169`**
  (merge of PR #138). Frozen contract baseline carried unchanged: UM-A rev-5
  (`docs/um/um-a/04-node-protocol-v1.md`, commit `048fc170…`), rev-6 power-loss
  overlay (`04-node-protocol-v1.rev6.md`), rev-7 Linux-traffic overlay
  (`04-node-protocol-v1.rev7.md`, PR #135 merge `8a3759ba`), `docs/um/contracts/v1/**`,
  and `docs/um/um-lt-*.md`.
- **Amends:** only the **Center database runtime**. It does **not** revise,
  relax, re-interpret or re-version the frozen wire protocol revisions (rev-5 /
  rev-6 / rev-7), signatures, canonical encoding, report identity, dedupe,
  high-water, ACK ordering, RBAC/auth/TOTP/session/CSRF, purge confirmation,
  UM-LT lower-bound/`source_epoch` semantics, or any UM-D feature.
- **Does not edit frozen files.** Nothing under `docs/um/um-a/04-node-protocol-v1*.md`,
  `docs/um/contracts/**` or `docs/um/um-lt-*.md` is modified by this ADR. The
  superseded statements in §4 are amended **by reference**: the frozen files stay
  byte-identical (SHA-256 recorded at gate E0), and any literal edit to them is a
  separate authorized contract-amendment PR with independent review.

### Identifier note (recorded defect)

`docs/um/um-a/02-technology-selection-adr.md` **L120** already uses the identifier
`ADR-UM-005` for *Deployment: systemd on the center VPS*. The Owner directive
fixes this document's title as `ADR-UM-005: PostgreSQL as the Center database`, so
the repository now has **two different decisions under one identifier**. Until an
authorized contract amendment renumbers one of them (recommended: this ADR becomes
`ADR-UM-009`), cite this document as **`ADR-UM-005-DB`** or by path
`docs/um/um-127/11-postgresql-architecture-adr.md`. **This ADR never redefines
deployment** (ADR-UM-005 in `02` stands unchanged: systemd, no containers, no
Kubernetes, no reverse-proxy fleet, no message queue).

---

## 1. Context

1. `02` **ADR-UM-004 (L94–118)** selected "SQLite WAL first, PostgreSQL behind an
   explicit gate" for a single 2C4G center at a ≤200-node planning ceiling, and
   `05 §5 (L157–169)` defined the measurement gate that would open PostgreSQL.
   Both remain the published text at `52939169`.
2. On **2026-11-29** the Owner issued a formal directive that supersedes that
   plan: the Center database is **PostgreSQL as the single final database**;
   the SQLite Center runtime is **retired**, not dual-maintained.
3. The directive is an **authorization change, not a measurement result**: it
   selects the engine ahead of the gate's thresholds. No capacity, latency,
   durability or restore measurement exists for the Center on PostgreSQL at
   `52939169`. Every such value in this document is therefore either a frozen
   contract value carried over, or explicitly marked
   `UNMEASURED — requires E1/E4 evidence`.
4. The directive is narrow: it approves **PostgreSQL as the storage engine** and
   the pgx/v5 + pgxpool Go data path. It explicitly does **not** approve more
   disk, shorter retention, larger quotas, off-host storage purchase, PG HA,
   real R1, or production deployment (§3, §9, and `12` §3–§4).

## 2. Decision

| # | Decision |
| --- | --- |
| **D1** | The Center's **single final database is PostgreSQL**. There is no second Center backend and no long-term dual-maintained SQLite Center runtime. |
| **D2** | The Center access layer is Go `pgx/v5` with `pgxpool`. `database/sql` is not required for the Center storage path; the existing storage interface boundary (`02` L97–99, `03` L34) is preserved so handlers, query layer, admin API and frozen contracts do not change. |
| **D3** | **One PostgreSQL instance**, one cluster, on the Center host, reachable only via loopback/private socket. Replicas, standby, logical replication, sharding, connection poolers and managed/hosted PG are **not** introduced. |
| **D4** | Baseline major version **PostgreSQL 17**; version policy in §6.2. |
| **D5** | Schema management is a **forward-only, integer-versioned, fail-closed** migration set owned by a dedicated migration role, mirroring the SQLite `SchemaVersion` fail-closed rule (implementation baseline `um/internal/store/schema.go` `SchemaVersion = 17`, fail-closed at L1085–1088). |
| **D6** | Durability is **not weakened** by the engine change: `synchronous_commit=on`, `fsync=on`, `full_page_writes=on`, WAL on, no `UNLOGGED` data tables, and **ACK only after a confirmed commit** (§8). |
| **D7** | Retention, quotas, purge rules, tombstone/graveyard semantics, the policy-B overlap contract and the **5 GiB active / 10 GiB overlap** planning basis are carried over **unchanged** (§9). |
| **D8** | Security is expressed as **dedicated least-privilege roles** + **SCRAM-SHA-256** + loopback/private-only networking + a strict secret-handling rule (§10). No application superuser, no internet-exposed `5432`. |
| **D9** | All correctness that the SQLite design obtained from "one writer process" is obtained from **explicit database primitives** — row locks, `SELECT … FOR UPDATE`, unique constraints, CAS updates, and narrowly scoped advisory locks. A process-local Go mutex may reduce contention but must never be the **only** serialization (§11.1.2). |
| **D10** | Time-series tables are **range-partitioned by the retention basis (`collected_at`)**, and **no partitioned table may be the sole enforcement point** for global identity: `report_id`, `(node_id, nonce)`, `(node_id, boot_gen, boot_id, seq)` and the boot high-water are enforced by non-partitioned global tables (§12). Where a SQLite per-table `UNIQUE(node_id, report_id)` cannot survive partitioning, the residual gap is **recorded as a downgrade, not hidden** — see `14` §3.3a (dedupe window 8 d vs payload retention 30 d). |
| **D11** | Partition removal (drop/detach) is permitted **only** when every row in the partition is expired for its class **and** not archive-protected (§13). |
| **D12** | SQLite→PostgreSQL conversion is an **offline, one-way, deterministic, resumable, dry-run-first tool** with canonical verification beyond row counts, **no dual-write**, and an explicit rollback-class policy (§14, `14`). |
| **D13** | Backup/restore moves to **base backup + WAL archiving + PITR**, while the **security ledger stays an independent file with signed checkpoints outside every restored database**; latestness and quarantine rules from `05 §6.3` are retained and strengthened (§15). |
| **D14** | **No PostgreSQL capacity claim is made.** The 5 GiB/10 GiB basis and the quota table stand; PG sizing, WAL, autovacuum and backup cost terms are `UNMEASURED — requires E1/E4 evidence` (§16). |

## 3. Status, scope boundaries and authority

### 3.1 What the Owner directive authorizes

- PostgreSQL as the Center database engine, pgx/v5 + pgxpool as the data path,
  one instance, the schema-versioning approach, the migration tool, and the
  backup/PITR approach **as design contracts to be implemented and evidenced**.
- Retirement of the SQLite Center runtime as the **target state**, i.e. no
  long-term dual-write or dual-maintenance obligation.

### 3.2 What it does not authorize

- Production deployment, cutover, or enabling any of this on a live Center.
- Deleting the SQLite storage path or its tests before gates E1–E4 produce bound
  evidence; until cutover the running system's SQLite database remains
  authoritative and must keep its frozen durability behaviour.
- Any change to frozen wire protocol revisions, contracts, vectors, negative
  cases, UM-LT semantics, or UM-D behaviour.
- Any capacity, retention, quota, disk, off-host or availability commitment
  (§9, §16, `12` §3).

### 3.3 Out of scope (other programs, unchanged)

- **VPS Monitor → Go (UM-G2)**: later phase, out of scope here.
- **VPS local storage**: stays SQLite/lightweight (per-node Monitor and agent
  local state). This ADR changes only the **Center** database.
- **Agents**: stay Go + durable spool; the agent side of the protocol is
  untouched.
- UM-F (remote write) remains DEFERRED; production remains HOLD.

## 4. Superseded / amended statements (exact cites)

Legend: **SUPERSEDED** = the engine/file clause no longer applies to the Center;
**RE-EXPRESSED** = the behaviour is retained, the SQLite-specific expression is
restated for PostgreSQL; **UNCHANGED** = retained verbatim, quoted here only to
prove it is not weakened.

### 4.1 `docs/um/um-a/02-technology-selection-adr.md`

| # | Lines | Quoted statement (verbatim fragment) | Amendment |
| --- | --- | --- | --- |
| A1 | **L94** | `## ADR-UM-004 — Database: **SQLite WAL first, PostgreSQL behind an explicit gate**` | **SUPERSEDED** as the Center decision. PostgreSQL is the single final Center database (D1). ADR-UM-004 keeps historical status only. |
| A2 | **L96–99** | "Decision: SQLite (WAL mode) with a single writer process for v1, `database/sql` with `modernc.org/sqlite` (pure Go, no CGO) so the center stays a static binary. All SQL lives behind a small storage interface so a future PostgreSQL backend does not change handlers/contracts." | Engine/driver clauses **SUPERSEDED** (pgx/v5 + pgxpool, no `modernc.org/sqlite` for the Center). The **storage-interface sentence is UNCHANGED and strengthened**: the handler/contract layer must not change (D2). |
| A3 | **L101–106** | "Configuration: `journal_mode=WAL`, `synchronous=FULL` … `foreign_keys=ON`, `busy_timeout` bounded, `wal_autocheckpoint` tuned, periodic checkpoint, `VACUUM`/incremental-vacuum policy for retention. Files 0600 in a 0700 data directory; DB on the local SSD only." | **SUPERSEDED** as Center runtime. Equivalent guarantees are **RE-EXPRESSED**: WAL + `synchronous_commit=on` + `fsync=on` + `full_page_writes=on` (§8); FK enforcement by real `FOREIGN KEY` constraints where partitioning allows, and by explicit transaction invariants where it does not (`14` §3, `13` §4); autovacuum/checkpoint policy replaces `wal_autocheckpoint`/`VACUUM` (§13 §11); data-directory file modes become PG-cluster ownership + role model (§10). |
| A4 | **L108–112** | "Why not PostgreSQL now: single 2C4G center, <10 events / ~200 nodes planning ceiling, one writer, modest write rate; SQLite reduces deployment, backup and maintenance cost. It stays sufficient while it meets the gate in [doc 05]… Why not a hosted/remote DB: adds a network dependency and a second trust boundary for monitoring data." | **SUPERSEDED** by Owner directive. The **hosted/remote-DB rejection stands**: PG is local, single-instance (D3), so no new network trust boundary is created. |
| A5 | **L114–118** | "PostgreSQL decision gate (one of): sustained ingest writes > 50 writes/s for 1 h …; DB > 24 GB …; p95 write transaction > 50 ms; need for concurrent writers …; or a true HA/read-replica requirement. A migration plan must be reviewed as its own phase before any switch." | **SUPERSEDED as an authorization trigger** (the Owner directive already selects PG). The thresholds are **retained as non-normative diagnostic alarms** for E4 regression tracking. The final sentence is **UNCHANGED in force**: the migration plan is still its own reviewed phase (this ADR + `14` + E0–E7). |
| A6 | **L187–188** | "No new service, container, database, message broker, agent framework or observability SaaS without a new ADR and owner review." | **SATISFIED, not amended.** This ADR is the new ADR and `12` is the owner review; PostgreSQL is therefore admitted as a second systemd service/process/user, and nothing else in that clause is loosened. |
| A7 | **L211–213** | "Driver choice (`modernc.org/sqlite`) must be benchmarked in UM-B; if write latency is unacceptable, CGO `mattn/go-sqlite3` is the fallback, then the PostgreSQL gate." | **SUPERSEDED.** There is no `mattn/go-sqlite3` fallback and no SQLite performance path for the Center. Any SQLite code that remains is a migration source only (`14` §2). |
| A8 | **L10–12** | "`database/sql` for storage" (ADR-UM-001 interface selection) | **SUPERSEDED in part.** The Center's storage path is now pgx/v5; whether it is reached through `database/sql`'s driver interface or native pgx is an implementation detail (D2 records the choice), not a frozen contract. The wire protocol, canonical signing and identity rules it sat beside are unchanged. |
| A9 | **L181** | "(a) SQLite driver" (ADR-UM-007 consequence) | **SUPERSEDED.** The Center driver is `pgx/v5`; SQLite remains only as the offline migration source. |

### 4.2 `docs/um/um-a/05-retention-capacity-backup.md`

| # | Lines | Quoted statement (verbatim fragment) | Amendment |
| --- | --- | --- | --- |
| B1 | **L157–169** (`§5 Database gate (SQLite → PostgreSQL)`) | "v1: SQLite WAL, single writer process, `synchronous=FULL`. PostgreSQL migration (its own reviewed phase) when any is measured/decided:" + the trigger table (`>50 writes/s for 1 h`; `DB >24 GB`; `p95 durable commit >50 ms`; `separate processes must write concurrently`; `multi-instance/replica/HA required`; `SQLite corruption/lock incident not structurally preventable`) | **SUPERSEDED**. §5 is retired as an authorization mechanism for the Center backend; PG is decided by directive. The table remains a **diagnostic** checklist during E4, except the last row, which is moot for a PG backend. **No other word in §5 authorizes disk, retention or quota change.** |
| B2 | **L77–79** (`§3` rule 6) | "After a large purge, full `VACUUM` is scheduled (SQLite cannot otherwise return pages from the middle/oldest end to the OS); `auto_vacuum` incremental is enabled but full VACUUM is the guaranteed shrink step." | **SUPERSEDED.** PG returns space to the table's free space map automatically; the guaranteed shrink step becomes `VACUUM FULL` (or an equivalent rewrite) **only in an operator-approved maintenance window** with free-space preconditions (§13 §11). Bounded-delete batching and resumability (rule 1, L62–65) are **UNCHANGED**. |
| B3 | **L99–100** | "`WAL` \| ≤1 GB \| checkpoint bounded" / "`VACUUM temp` \| up to ~1× the DB size transiently \| full VACUUM needs free space ≥ DB size" | **RE-EXPRESSED, not relaxed.** These SQLite-specific cost terms are replaced by PG's `pg_wal` bound (`max_wal_size` + archive backlog) and rewrite-temp terms. The **40 GB budget arithmetic (L105–107) and its 150-node consequence (L109–112) are NOT relaxed**; they are marked as needing re-measurement (§16, Q-SIZE still PENDING). |
| B4 | **L186–191** (`§6.2` mechanics) | "Nightly (and pre-migration) SQLite consistent backup (`VACUUM INTO`/backup API), `integrity_check`/`quick_check` + schema/table-shape check, SHA-256 manifest, compressed, then encrypted before leaving the center host …" | **RE-EXPRESSED.** `pg_basebackup` + WAL archiving + `pg_verifybackup` replace `VACUUM INTO`/`integrity_check`; the **manifest, compression, encryption-before-leaving-host, 2 local verified copies, and restore-drill requirements are UNCHANGED** (§15). |
| B5 | **L202–248** (`§6.3` ledger/quarantine) | Append-only `security-ledger.jsonl` with `prev_hash` chaining, signed checkpoints, fsync-before-DB-commit ordering, latestness comparison `(seq, record_hash)`, quarantine on unverifiable ledger, replay-before-ingest, pre-purge restore requires explicit Owner confirmation. | **UNCHANGED and STRENGTHENED.** The ledger remains a **file outside every restored database**; the in-database `security_ledger` table at schema v17 is a **mirror, never the authority** (`14` §6). A **valid but stale** ledger forces quarantine (§15.4). |
| B6 | **L259–264** (`§7` Non-goals) | "…no PostgreSQL/HA/object storage switch without a new owner-approved design; no backup of VPS root credentials (none exist centrally)." | **CONDITIONALLY SATISFIED — becomes satisfied only when this PR is merged and its Owner-decision register is on main; until then OWNER-DECISION-REQUIRED, for the Center database only** (D1 + `12`). The **HA/object-storage half and the credential exclusion are UNCHANGED**; PG HA, replicas, off-host purchase and object storage are still forbidden (§7). |

### 4.3 `docs/um/um-a/03-architecture-and-trust-boundaries.md`

| # | Lines | Quoted statement (verbatim fragment) | Amendment |
| --- | --- | --- | --- |
| C1 | **L15** (context diagram) | `core <--> db[(SQLite WAL, 0600)]` | **SUPERSEDED.** Becomes `core <--> db[(PostgreSQL 17, loopback, SCRAM)]`, plus the independent `security-ledger.jsonl` file boundary. |
| C2 | **L34** (component diagram) | `store["storage interface (SQLite v1)"]` | **RE-EXPRESSED.** `store["storage interface (PostgreSQL v1)"]`; the interface boundary and the "no handler/contract change" rule are **UNCHANGED**. |
| C3 | **L96–98** (§4 item 4) | "Accepted → one durable SQLite transaction (data + dedupe + sequence) with `synchronous=FULL`, then an ACK (`server_time`, `next_seq`, `config_version`, result). No ACK before commit." | **RE-EXPRESSED, semantics UNCHANGED.** One durable PostgreSQL transaction; durability from `synchronous_commit=on` + `fsync=on`; **still no ACK before commit** (§8, §11). |
| C4 | **L118** (deployment table) | "\| Data directory \| `/var/lib/um-center/` 0700 (`umcenter:umcenter`), SQLite 0600, `synchronous=FULL` \|" | **SUPERSEDED.** Center data directory keeps `0700 umcenter:umcenter` for spool/config/ledger; the database lives in a **separate PG cluster directory owned by the PG service user (`0700`)**, unreachable by `umcenter` at the filesystem level (§10). |
| C5 | **L131** (trust boundary B4) | "\| B4 \| center process ↔ SQLite files \| SQL \| OS permissions (umcenter only), bounded SQL \| process crash ≠ corruption; backup/restore path \|" | **SUPERSEDED.** B4 splits into **B4a** (center process ↔ PostgreSQL over loopback/private socket; SCRAM + role grants + bounded SQL) and **B4b** (PostgreSQL process ↔ cluster files; OS ownership, `0700`, no `umcenter` access). Crash semantics: committed transactions survive; uncommitted work rolls back; corruption recovery is backup/PITR, not file copy. |
| C6 | **L142–152** (§6, process isolation) | "**Process isolation is NOT claimed.** UM-B..UM-E run web and ingest as two listeners/handler stacks **inside one center process** for SQLite single-writer simplicity. … A compromise of the ingest handler inside that process is therefore equivalent to a center-process compromise for data exposure purposes …" | **PARTLY AMENDED, honestly.** The **handler-level claim is UNCHANGED** (web/ingest still share one process; no process-isolation claim). What changes is only the storage boundary: a center-process compromise now yields the **runtime database role** rather than raw database files. This is **not claimed as a security improvement**; SEC-19/20 must be re-expressed and proven at E6 (§10.6). |
| C7 | **L263** | "…stored as SQLite signed INTEGER; ACK `next_seq` is null only on generation exhaustion." | **RE-EXPRESSED.** Stored as PostgreSQL `BIGINT` (signed 64-bit) with equivalent range CHECKs; `next_seq` null rule **UNCHANGED**. |
| C8 | **L280** (§11 systemd) | `ReadWritePaths=/var/lib/um-center` | **UNCHANGED.** The center unit still writes only `/var/lib/um-center`. It does **not** get filesystem access to the PG cluster; a separate PG unit owns that path. Existing `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` already permits loopback TCP/Unix-socket access, so no sandbox relaxation is required. |

### 4.4 `docs/um/um-a/04-node-protocol-v1.md` (**frozen; not edited**)

| # | Lines | Quoted statement (verbatim fragment) | Amendment |
| --- | --- | --- | --- |
| D1 | **L428–434** (`§6.2 Durability and acknowledgement semantics`) | "Center: `PRAGMA journal_mode=WAL`, `synchronous=FULL` (fsync on commit) — the previously considered `synchronous=NORMAL` is **rejected** … A report is acknowledged only after the transaction (data + dedupe + sequence/boot) has committed durably. Commit failure → 503, no ACK, agent retries." | **RE-EXPRESSED for storage only; the normative behaviour is UNCHANGED.** `PRAGMA journal_mode=WAL`/`synchronous=FULL` become `wal_level>=replica` + `synchronous_commit=on` + `fsync=on` + `full_page_writes=on`; "commit failure → 503, no ACK, agent retries" is verbatim retained. The frozen file keeps its text; this ADR is the binding interpretation of what those words mean on PG. |
| D2 | **L956** (`§13` heading) | `## 13. Numeric bounds, ACK exhaustion and SQLite storage semantics (rev 5)` | Heading **frozen**; its storage half is re-expressed in `13`. |
| D3 | **L961–968** (item 1) | Canonical decimal `[1, MAX_NUMERIC]` with `MAX_NUMERIC = 9223372036854775806`; parsed as `uint64`, range-checked, then converted to `int64`; "a wrapped value is never stored". | **UNCHANGED** (wire and parse semantics). Storage target is `BIGINT`, which is the same signed 64-bit domain (`13` §2). |
| D4 | **L982–990** (item 4) | "**SQLite mapping**: all protocol numeric state is stored as SQLite `INTEGER` (signed 64-bit) with `CHECK` constraints matching the bounds above — never as TEXT, BLOB or REAL, never as an unsigned value. Hash/hex/id fields stay TEXT; timestamps are `INTEGER` epoch seconds. `next_seq` is nullable `INTEGER`. … Internal rows that only carry an 'unset' state use `NULL`, not `0`." | **RE-EXPRESSED with every normative clause retained.** `INTEGER` → `BIGINT`; "never TEXT/BLOB/REAL/unsigned" is ported verbatim as a PG CHECK/type rule; "hash/hex/id stay TEXT"; "timestamps are epoch seconds" (now `BIGINT`, with `TIMESTAMPTZ` allowed only for non-contract operator metadata); "unset is `NULL`, not `0`" is **UNCHANGED and enforced** (`13` §2.4). |
| D5 | **L991–994** (item 5) | "the numeric high-water, dedupe rows and payload rows commit in one WAL transaction with `synchronous=FULL`; there is no in-memory-only high-water and no ACK before commit. A failed commit leaves no partial numeric state." | **UNCHANGED in substance**: one PostgreSQL transaction, same participants, same no-ACK-before-commit, same no-partial-state guarantee (§11 b.1, §8). |
| D6 | **L995–999** (item 6) | "…`SQLite round-trip` of the maximum values, and no TEXT/REAL representation (query the schema and assert column affinities/CHECKs)." | **RE-EXPRESSED**: the round-trip and schema assertions are re-targeted to PostgreSQL (`BIGINT` bounds round-trip at `MAX_NUMERIC`; column types and CHECKs asserted from `information_schema`/`pg_constraint`). This is a **test-target change only**; the requirement to assert data types instead of trusting the parser is **UNCHANGED**. |
| D7 | Everything else in `04` (headers §2, signing strings §3, enrollment §4, report semantics §5, replay/sequence §6.1, rotation §7, errors §8, classes §9, versioning §10, agent runtime §11, vectors §12) | — | **UNCHANGED. Not in scope of this ADR.** No header, signing string, endpoint, enum, error code, cap, or vector changes. |

### 4.5 `docs/um/contracts/v1/README.md` (**frozen; not edited**) and `docs/um/README.md`

| # | File / lines | Quoted statement (verbatim fragment) | Amendment |
| --- | --- | --- | --- |
| E1 | `contracts/v1/README.md` **L72–75** | "`boot_gen`/`seq` are canonical decimals in `[1, 9223372036854775806]`, validated before signed-64-bit conversion and stored as SQLite INTEGER; `next_seq` is nullable only on generation exhaustion. No leading zeros, `+`, whitespace or uint64 wrap." | **RE-EXPRESSED**, exactly as D4 above: canonical decimal validation, bounds, nullability and no-wrap are **UNCHANGED**; the physical type is `BIGINT`. The contract file is not edited. |
| E2 | `docs/um/README.md` **L71** | "\| [um-a/05-retention-capacity-backup.md] \| 30-day history retention, deletion rules, capacity model/limits, SQLite→PostgreSQL gate, backup/restore (RPO/RTO) \|" | **STALE INDEX LINE.** Retained as historical; the authoritative status is this ADR + `12`. Not edited here. |
| E3 | `docs/um/README.md` **L102–104** | "…`report_id` dedupe and `synchronous=FULL`; numeric fields are bounded to `MAX_NUMERIC` and stored as SQLite INTEGER; …" | **RE-EXPRESSED** per D4/E1: `synchronous=FULL` → PG durability set (§8); `SQLite INTEGER` → `BIGINT`. |

### 4.6 `docs/um/um-a/06-threat-model-security-tests-performance.md`

| # | Lines | Quoted statement (verbatim fragment) | Amendment |
| --- | --- | --- | --- |
| F1 | **L26** (assets) | "platform integrity (center binary/config, SQLite DB/backups, master key, tunnel token)" | **RE-EXPRESSED**: `PostgreSQL cluster/data/backups`; the master key and tunnel token remain assets. |
| F2 | **L72** (SEC-19) | "Ingest handler compromised (same process) \| no VPS write path; node auth separate; **same-process DB/admin-memory exposure accepted in v1**; process split is a future decision, not claimed now" | **RE-EXPRESSED, same honesty.** The accepted exposure now includes the **runtime DB role's data access**; it still does **not** include DDL, backup, ledger-file or master-key access. Not a security-improvement claim; E6 must prove the role boundary. |
| F3 | **L144–146** (invariant 16) | "…parsed/range-checked before signed-int conversion, stored as SQLite INTEGER, and ACK `next_seq` exhaustion is explicit (`null`) rather than wrapping." | **RE-EXPRESSED** per D4. The invariant ("no wrap, explicit exhaustion") is **UNCHANGED**. |
| F4 | **L188–199** (`§7.1`, incl. L198 "Backup <10 min; retention <5 min/hour; 30-day DB ≤14 GB policy B at 200 nodes"; L199 "500-node stress \| passes or PostgreSQL gate opens") | — | **AMENDED as follows, not relaxed.** (a) `≤14 GB` and every other target are **UNCHANGED as gates**, but the "DB size" is now measured as PG cluster size incl. WAL/index/bloat (`UNMEASURED — requires E4 evidence`). (b) L199's alternative ("or PostgreSQL gate opens") is **moot**: the backend decision is already made, so a 500-node failure is now a **capacity miss reported under E4** that forces a Q-SIZE/Q-HOST Owner decision — it never relaxes the gate or silently resizes. |

### 4.7 Implementation / planning artifacts (not frozen, cited for traceability)

| # | File / lines | Quoted statement | Amendment |
| --- | --- | --- | --- |
| G1 | `docs/um/um-127/04-implementation-plan.md` **L38** | "\| 8 \| SQLite store（WAL/FULL/30d/ledger/mapping versions） \| 04 §13、05 \| 无 \| **NEW** \| B1/B2 \|" | **RE-EXPRESSED**: the storage slice targets PostgreSQL; the *deliverable content* (30d retention, dedupe/high-water, ledger, mapping versions) is unchanged. |
| G2 | `docs/um/um-127/04-implementation-plan.md` **L90** | "2. `um/internal/store`：SQLite WAL + `synchronous=FULL`；表：…；数值 INTEGER+CHECK；30d retention 骨架。" | **RE-EXPRESSED** to PG WAL/`synchronous_commit=on`, `BIGINT`+CHECK, same table set, same 30d skeleton. |
| G3 | `docs/um/um-127/05-owner-decisions.md` **L29** (Q-TECH) | "Go + Vue3/TS/Vite/uPlot + SQLite WAL FULL" | **PARTIAL SUPERSEDE**: the database component of Q-TECH is decided by the 2026-11-29 directive; the Go/frontend components and **all other Q-*** stay as recorded (Q-TECH's other halves were never approved either). |
| G4 | `docs/um/um-lt-capacity.md` **L25** | "\| Existing store schema \| version 13, SQLite WAL `synchronous=FULL`, STRICT tables \| `um/internal/store/schema.go` \|" | **STALE** (implementation schema is v17, `schema.go` L46). **Not amended for semantics**: UM-LT capacity basis (L23–24: **5 GiB** active / **10 GiB** overlap, `1 GiB = 1 073 741 824 B`) is **UNCHANGED** (§9). |
| G5 | `docs/um/um-lt-capacity.md` **L70–72** | "This does not change the SQLite→PostgreSQL gate (doc 05 §5: >50 writes/s …)" | **STALE**: the gate is superseded (B1). The document's **payload-basis arithmetic is unaffected**. |
| G6 | `docs/um/um-lt-capacity.md` **L209–216** | VACUUM temp rule, disk-pressure order, "the PG gate is unchanged" | **VACUUM/GATE half superseded** by B1/B2/§13 §11; **disk-pressure degradation order and quota alarms UNCHANGED** (§13 §12). |

### 4.8 Explicit non-amendment statement

> These amendments apply to the **Center database runtime only**. The wire
> protocol revisions rev-5, rev-6 and rev-7 are byte-identical and normative as
> published: headers, signing strings, canonical encoding, report identity,
> `report_id`/nonce/seq dedupe, boot high-water and generation-gap rules,
> ACK-after-commit ordering, closed error vocabulary, size caps, `node_class`
> isolation, six-token Windows telemetry, versioned route mapping, RBAC /
> password / TOTP / session / CSRF, purge confirmation, retention values,
> UM-LT lower-bound and `source_epoch` semantics, and every UM-D feature are
> **unchanged**. Any future change to those requires the separate frozen-contract
> revision process (independent review **before** implementation), not this ADR.

## 5. Scope boundaries

| Area | In scope of this ADR | Explicitly out of scope |
| --- | --- | --- |
| Engine | PostgreSQL 17 single local instance for the Center | TimescaleDB, Citus, sharding, replicas/standby, logical replication, PG HA cluster, managed/hosted PG, multi-center |
| Data path | `pgx/v5` + `pgxpool`, storage interface preserved | ORM, query builder, `database/sql` abstraction churn, stored-procedure business logic |
| Schema | Forward-only versioned migrations, baseline derived from SQLite v17 semantics | Any semantic change to a contract table, any retention/quota change, any new domain table that invents protocol meaning |
| Migration | Offline one-way conversion tool + canonical verification | Dual-write, CDC, triggers feeding SQLite, reverse migration, continuous sync |
| Runtime | Same Go binary/deployment model (systemd), same listeners | Containers/Kubernetes, external pooler, message queue, cache tier (Redis), analytics DB (ClickHouse/InfluxDB) |
| Ops | WAL archiving, base backup, PITR, restore quarantine | HA failover, cross-region copy purchase, off-host destination selection (`Q-BACKUP` PENDING) |
| Network | Loopback/private-only PG access | Public `5432`, internet-facing DB listener, DB access from agents or browsers |

## 6. Technology baseline

### 6.1 Component baseline

| Component | Baseline | Constraints |
| --- | --- | --- |
| PostgreSQL server | major **17** (current stable at decision date) | core `postgresql-17` packages from the OS distribution or the upstream PGDG repository; **no forks/derivatives** |
| Driver | **`github.com/jackc/pgx/v5`** | pinned by version + commit in `go.sum` and the dependency register (`02` ADR-UM-007 L181–184); no alternate PG driver |
| Pool | **`pgxpool`** (v5) | separate ingest/web pools, explicit `MaxConns`, health-check on acquire (§13 §10) |
| Migration runner | in-repo Go runner, forward-only integer versions | no third-party migration framework without a new ADR; mirror fail-closed newer-version rejection (`schema.go` L1085–1088) |
| Schema source of truth | hand-reviewed `schema_postgres.sql` baseline + ordered migrations | a machine-generated draft is allowed as an aid but **never** authoritative; the generator is a dev tool, not a runtime dependency |
| Extensions | **none required** | optional `pg_stat_statements` only after dependency review; no `pgcrypto` (Argon2id/TOTP stay in Go), no `uuid-ossp` (ids are canonical strings from the wire), no FDW, no `postgres_fdw`, no `pg_repack` |

### 6.2 Version policy

1. **Major version**: one supported major at a time (17 at baseline). A major
   upgrade requires: an upgrade runbook, a rehearsal on a restored copy of
   production-sized data, `pg_upgrade` **or** dump/restore as decided in that
   runbook, and a fresh restore drill — recorded as evidence, not assumed.
2. **Minor releases**: applied as ordinary security/maintenance updates after
   the E-gate evidence exists; a minor upgrade must not change contract-table
   types, collation, or default `ORDER BY` behaviour in a way that alters query
   results (a `CREATE COLLATION`/ICU change is a contract-affecting change).
3. **Schema downgrade**: not supported. The Center refuses to start when
   `pg_schema_migrations` records a version newer than the build (mirroring the
   SQLite rule in `schema.go:1085-1088`) — a *schema* guard, not a server-version
   guard. A newer PostgreSQL **major** is a separate question handled by the
   upgrade runbook in §6.2.1 (forward-only migration on a copy, never in place).
4. **Locale/encoding**: cluster `UTF8` with **`LC_COLLATE=C`** (byte-wise
   ordering) so identifier ordering, `ORDER BY` and the `lower(username)` unique
   index are deterministic across hosts. `C.UTF-8` is **not** equivalent: under
   glibc it performs full Unicode case folding in `lower()`, whereas SQLite
   `COLLATE NOCASE` folds ASCII only, so a `C.UTF-8` cluster would accept/reject a
   different set of usernames than the frozen constraint. If a Unicode-aware
   collation is ever wanted it is a contract-affecting change.

## 7. Explicitly NOT introduced

`TimescaleDB` · `Redis` · `ClickHouse` · `InfluxDB` · `Kubernetes` · a PostgreSQL
HA cluster / streaming standby / failover manager · multi-center or multi-region
deployment · a distributed queue or broker · an external connection pooler
(`PgBouncer`/`pgpool`) · a cache tier · object storage · a hosted/managed database
service · an ORM · a CDC/dual-write pipeline · a second Center database backend.
Any of these requires a **new** ADR and Owner review (`02` ADR-UM-007 L187–188).

## 8. Durability requirements (non-negotiable)

| # | Requirement | Enforcement |
| --- | --- | --- |
| U1 | `synchronous_commit = on` | cluster config **and** a startup assertion that reads the effective value; a non-`on` value is a **startup failure**, not a warning |
| U2 | `fsync = on` | same assertion; `fsync=off` is a startup failure |
| U3 | `full_page_writes = on` | same assertion |
| U4 | WAL enabled; `wal_level >= replica` (needed for archiving/PITR) | config assertion |
| U5 | **No `UNLOGGED` tables** in any contract table (including partitions) | schema test enumerating `pg_class.relpersistence='u'` for the app schema; a non-empty result fails E2 |
| U6 | **No ACK before commit** | the ingest path may emit an ACK only after a successful `COMMIT` return; ambiguous commit is resolved by idempotency re-read, never by optimistic ACK (`13` §9) |
| U7 | No durability-weakening escape hatches (`synchronous_commit=local/off`, `fsync=off`, `wal_level=minimal`, `archive_mode` disabled while claiming PITR, `commit_delay` used without a confirmed-commit ACK) | config assertion + E3 evidence |
| U8 | `TEMPORARY`/`UNLOGGED` relations may exist only for explicitly non-durable, non-contract scratch work (e.g. a maintenance query's temp sort) | schema/ops test; never a contract table, never a data destination |
| U9 | Constraint enforcement is not deferred to the application for anything the frozen contract calls durable state (higher-water, dedupe, uniqueness) unless this ADR explicitly records the downgrade with a mitigation (partitioned FK cases, `14` §3.3) | E2 conformance |

**Rationale (carried over verbatim in force):** `04` §6.2 L428–434 rejects
`synchronous=NORMAL` because an `accepted` ACK must survive OS/power loss; `05`
§6.1 L173–179 requires RPO 0 for process crash/bad deploy. The engine changes;
the durability promise does not.

## 9. Retention, quota and capacity: **unchanged**

1. Every value in `05` §1 (A/B), §2 (classes), §3 (deletion rules), §4 (capacity
   model) and §4.1 (global quotas) stands **unchanged**. This ADR is not a
   retention amendment and creates no retention authority.
2. The **planning basis** stands verbatim: **5 GiB active-only payload**,
   **10 GiB active+archived overlap (2×)**, `1 GiB = 1 073 741 824 B` — payload
   planning units, explicitly *not* a database-file hard limit
   (`docs/um/um-lt-capacity.md` L23–24, L143–144).
3. **Policy B is not approved by this ADR.** Q-RET is still PENDING; the design
   must keep both behaviours switchable and must not encode B as the only legal
   state (§13 §5.3, `12` §4).
4. **Quotas stand unchanged**: 200 active nodes planning / 250 hard on ≥60 GB /
   150 hard on 40 GB policy B, 100 per event, 10 archived events with data,
   50 catalog events, overlap ≤2×, `quota_exceeded` enrollment refusal at the
   hard limit (`05` §4.1 L118–128). Case B/C disk-pressure behaviour stays
   fail-visible (`05` §3 L62–76).
5. **The PG engine does not free disk by itself.** SQLite `VACUUM` temp terms
   disappear but PG adds WAL retention, bloat, autovacuum I/O and base-backup
   size; the arithmetic of `05` L105–112 is therefore **invalid as a claim and
   must be re-measured** (`UNMEASURED — requires E1/E4 evidence`). Until then the
   frozen assumption is unchanged: **40 GB with policy B supports ~150 nodes**,
   the center refuses enrollment at the hard quota rather than running out of
   disk, and 200 nodes still requires **Q-SIZE** (a larger disk) or policy A.
6. **No retention value, quota value, cadence value or capacity ceiling is
   approved by the PostgreSQL decision** (`12` §3).

## 10. Security model

### 10.1 Roles (least privilege, no shared credentials)

| Role | Purpose | Grants | Deliberately denied |
| --- | --- | --- | --- |
| `umc_runtime` | the Center service's only login role | `SELECT/INSERT/UPDATE/DELETE` on contract tables it needs; `USAGE` on its schema; sequence `USAGE` | `CREATE`/`ALTER`/`DROP`, `TRUNCATE`, ownership, `pg_read_all_data`-style blanket reads, access to backup/ops schemas, `COPY … FROM PROGRAM`, file access roles |
| `umc_migrator` | applies versioned migrations | `CREATE/ALTER` on app schema; owns the schema; updates `pg_schema_migrations` | runtime data access beyond DDL bookkeeping; no superuser |
| `umc_backup` | `pg_basebackup` / WAL archive verification | `LOGIN` with the `REPLICATION` attribute (PostgreSQL has no separate "base-backup privilege"; a non-superuser `pg_basebackup` requires `REPLICATION`, plus `pg_read_all_settings` if the tool reads server settings); not a superuser | DML on contract tables, `umc_migrator` powers |
| `umc_restore` | restores into a quarantine cluster/target | DDL + DML **only inside the quarantine target**, revoked before handover | any access to the production cluster |
| `umc_readonly_ops` (optional) | operator diagnostics | `pg_read_all_stats`-scoped views only | table data beyond allowlisted health views; no login from the public internet |

Rules: the application **never** runs as the cluster superuser or as the schema
owner; `PUBLIC` has no `CREATE` on `public`; `search_path` is pinned per role;
every role has a distinct credential; role membership is explicit and reviewed.

> **Amended by [16](16-e61-privilege-boundary-amendment.md) (E6.1).** The
> `umc_runtime` row above described "`SELECT/INSERT/UPDATE/DELETE` on contract
> tables it needs", and it was implemented as an **unbounded** grant on every
> table, present and future. That let a stolen serving credential manufacture
> the purge authorisation the forensic guards were asking for. There is now a
> **sixth** role, `umc_security`, which holds the writes to the authorisation
> chain; `umc_runtime` holds none of them, and the per-table matrix in
> `um/internal/store/pg_grants.go` is the single source of truth for both.
> `16` also amends §10.5's blast-radius table.

### 10.2 Authentication and network

- `password_encryption = scram-sha-256`; **no `trust`, no `md5`, no passwordless
  local rule** for the app role. (A `peer`-authenticated local rule is acceptable
  only for the OS-level maintenance user and must be recorded as such.)
- `listen_addresses = '127.0.0.1'` (single host) or a Unix socket only; if a
  private network is ever used, `hostssl` with TLS is mandatory. **No public
  `5432`**: no firewall opening, no tunnel hostname, no published port, no
  container port mapping.
- `pg_hba.conf` is ordered most-specific-first, deny-by-default; E6 must dump
  and diff it rather than trust a prose claim.

### 10.3 Secrets

- The runtime password is delivered from a `0600` file or `systemd`
  `LoadCredential=`, **never** from a command-line argument, environment dump,
  Git content, log line, error text, frontend bundle, URL, or a DSN that is
  printed. DSNs are parsed into a `pgx` config with the password assigned
  separately, and the redacted connection string is the only form ever logged.
- The **master key** (`/etc/um-center/master.key` 0600, `03` L327) stays outside
  PostgreSQL; TOTP secret envelopes remain encrypted by it; the DB never holds
  the key. A restore therefore still requires the separately stored master key
  (`05` §6.2 L197–198).
- Backup encryption keys stay owner-held; the Center holds no off-host
  destination credential until Q-BACKUP is decided.
- Ledger and checkpoint signing uses the same center master key; the key file is
  excluded from backups by rule and by test.

### 10.4 Data handling

- No plaintext session/CSRF tokens, TOTP secrets, passwords or node keys in any
  PG column (`03` L320–331 inventory, retained).
- Query logging, `pg_stat_activity` statements, auto-explain and slow-query logs
  may contain SQL text but must never contain bind values for secret-bearing
  parameters; parameterized statements only. `log_min_duration_statement` is
  permitted; `log_statement=all` is not enabled in production-like profiles.
- `pg_stat_statements` (if enabled) must be reviewed for secret leakage in query
  text; it stores normalized text, not bind values, and is still covered by the
  E6 secret scan because operators misconfigure it.

### 10.5 Blast radius (honest statement, not a claim of improvement)

| Compromise | Exposure under this ADR |
| --- | --- |
| center process / ingest handler | monitoring data reachable by `umc_runtime`, admin session memory; **no** DDL, **no** backups, **no** ledger file, **no** master key, **no** VPS/business write path |
| `umc_runtime` credential theft | same as above, until rotation; rotation is a documented operational step |
| PostgreSQL host/cluster compromise | full monitoring data, `admin_audit`, and the ability to tamper with durable state → treated as a **worst-case** event requiring restore from backup + ledger reconciliation (quarantine, §15.4) |
| backup theft | depends on owner key custody (`05` §6.2); no improvement claimed |

### 10.6 Required security re-expression (E6)

`06` SEC-16 (center DB stolen: 0600/0700), SEC-19 (same-process DB exposure) and
SEC-20 (host compromise) must be re-written as PG-specific tests: role-grant
matrix, `pg_hba` diff, SCRAM verification, no-public-listener proof, secret scan
of binaries/logs/DB/backups/frontend, ledger-outside-DB proof, and the
quarantine path. Writing this list is not evidence; E6 must produce it.

## 11. Transaction and concurrency semantics

### 11.1 Invariants

1. **One durable transaction per accepted report** covering: payload row(s),
   `report_dedupe`, `nonce_dedupe`, `seq_dedupe`, and the `node_boot` high-water
   — identical participants to the frozen contract (`04` §13 L991–994).
2. **Concurrency correctness comes from the database, never from a Go mutex.**
   A process-local mutex may reduce contention but must never be the only
   serialization of durable state. (Existing SQLite code uses a per-event purge
   mutex at `um/internal/store/b2_purge.go` L43–56; the PG design must add a
   transaction-scoped advisory lock **in addition**, so the invariant survives a
   second process or a restart.)
3. **Commit before ACK** (U6). Failure → closed code (`503 storage_unavailable`),
   no ACK, no partial state.
4. Every retry re-runs **full** signature/freshness/boot/seq/nonce/identity
   validation before any replay decision (`04` §7, `06` §5 inv. 5) — a PG
   retry loop must not bypass the high-water check.

### 11.2 Primitives usage map

| Primitive | Where | Why |
| --- | --- | --- |
| `SELECT … FOR UPDATE` on `node_boot` row | ingest, rotation proof, boot-gap acceptance | the single serialization point per node; no cross-node lock |
| Unique constraints | `report_dedupe(node_id,report_id)`, `nonce_dedupe(node_id,nonce)`, `seq_dedupe(node_id,boot_gen,boot_id,seq)`, `enroll_tokens(token_hash)`, `route_mapping_versions(event_id,windows_node_id,version)`, `route_mapping_versions(event_id,windows_node_id,effective_from)` | convert a race into a constraint violation that the handler maps to the frozen closed outcome (`duplicate`, `report_conflict`, `sequence_conflict`, `token_used`) |
| CAS `UPDATE … WHERE auth_epoch = $n` | admin credential/TOTP/role/enable changes, session rebinding | closes the old-password/verification race without holding a transaction across Argon2id (`um/internal/store/umc_auth.go` L379/L432/L469 pattern) |
| Advisory locks (`pg_advisory_xact_lock`) | per-event purge, per-node mapping version append, retention singleton | transaction-scoped, auto-released on commit/rollback, and **not** a substitute for row locks on data |
| Row-level `FOR UPDATE` on `purge_ops` | purge state machine | one durable executor per event; `purge_ops` already models states `purging→mapping→finalizing→completed` (`schema.go` L501–512) |
| `SKIP LOCKED` | **not used** for contract state | reserved for a future harmless maintenance reader; never for dedupe/high-water |

### 11.3 Isolation, retry, ambiguous commit

- Default `READ COMMITTED`; `SERIALIZABLE` is not used as a blanket setting (it
  would convert contention into aborts). Where a multi-row invariant needs it,
  prefer explicit `FOR UPDATE` ordering over raising isolation.
- **Retry** only on `40001 serialization_failure` and `40P01 deadlock_detected`,
  bounded (max attempts, jittered backoff, total deadline from the request
  context), and only for operations that are safe to re-run. Never retry a
  constraint violation as if it were transient — it is a semantic outcome.
- **Ambiguous commit** (connection lost during/after `COMMIT`): the outcome is
  unknown. Resolution is by **idempotency re-read**, not optimistic ACK — full
  algorithm in `13` §9.
- `statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout` are
  set per role/pool so a stuck transaction cannot hold WAL forever; a timeout is
  a closed `503`, never a partial ACK.

## 12. Partitioning strategy and the global-identity rule

### 12.1 What is partitioned

Range partitioning by `collected_at` (monthly buckets, retention-aligned) for the
high-volume telemetry/history tables:

`snapshots` · `report_metrics` · `report_event_reports` · `report_events` ·
`traffic_observation_reports` · `traffic_observations`; `admin_audit` (by `at`) is
**optional** — the decision is taken at E1 based on its measured size, and `14`
row 29 marks it the same way.

Not partitioned (bounded or identity-bearing): every identity/dedupe/high-water
table, `node_latest`, `node_configs`, `node_config_history`, `event_catalog`,
`purge_*`, `retention_*`, `capacity_state`, `aliases`, `umc_*`,
`traffic_observation_buckets` (bounded by `B ≥ 300 s` and 30 d), and
`route_mapping_*` (immutability + narrow unique keys).

### 12.2 The rule (normative)

> **Partitioning may never weaken global identity or uniqueness.** `report_id`,
> `(node_id, nonce)`, `(node_id, boot_gen, boot_id, seq)`, the boot high-water
> (`highest_gen`, `last_seq`), enrollment token hashes, purge tombstones, the
> event graveyard, and mapping version/`effective_from` uniqueness are enforced
> **only** by non-partitioned global tables or global unique constraints. A
> partitioned table may not be the sole enforcer of any of these.

Consequences that must be implemented and tested (E2):

1. PostgreSQL requires that a unique index on a **partitioned** table include
   all partition key columns. Therefore `(node_id, report_id)` **cannot** be a
   unique constraint on a partitioned table. The global enforcement point is the
   non-partitioned `report_dedupe` (and, for traffic, the same table, because a
   traffic report row exists only for an already-accepted snapshot report). The
   ingest transaction inserts the global dedupe row **first** and only then the
   payload rows; a duplicate is rejected before any payload write.
2. `snapshots.id` / `report_events.report_row_id` are generated identifiers, not
   identities. Where partitioning makes `node_latest.snapshot_id → snapshots(id)`
   and `traffic_observations → traffic_observation_reports` **unenforceable as
   real foreign keys**, the reference is enforced by the single transaction plus
   a periodic integrity query, and this downgrade is recorded explicitly in
   `14` §3.3 and re-checked at E1/E2. **A downgrade is recorded, not hidden.**
3. Replay/insert paths may never rely on "the row is probably there because the
   partition exists"; the dedupe read goes to the global table.
4. Partition pruning must not change semantics: every query keeps the explicit
   `event_id` + time predicate from the frozen two-layer scope rule (`03` §7
   L180–182).

### 12.3 Partition lifecycle

- Partitions are created **ahead** of need (default retention horizon + one
  future month) by a maintenance job; a missing future partition is an alarm and
  must fail closed (insert to a missing partition creates no destination — with
  `DEFAULT` partition present it must be explicitly handled, not silently
  absorbed; a `DEFAULT` partition holding rows is an alarm condition).
- Partition naming is deterministic (`<table>_p<YYYYMM>`), so the drop guard can
  enumerate partitions without a catalog guess.
- Indexes are created on the partitioned parent so every partition inherits
  them. An index added later to a **partitioned** table cannot use
  `CREATE INDEX CONCURRENTLY` (PostgreSQL does not support concurrent builds on
  partitioned tables). The recipe is: build the index `CONCURRENTLY` on **each
  leaf partition** (outside a transaction block — the migration runner must
  support a non-transactional step), then create the matching index on the
  partitioned parent, which is a metadata-only operation, and finally assert
  `indisvalid` for every partition index in `pg_index`.

## 13. Policy-B retention interaction with partitions

### 13.1 The rule (normative)

> A whole partition may be dropped/detached **only** when **every** row in it is
> expired for its retention class **and** it contains **no archive-protected
> row** (an archived event inside its `T + 30 d` archive tail), **and** no purge
> operation or copy/backup is reading it.

Otherwise deletion is **row-level, bounded and resumable** exactly as `05` §3
rule 1 requires (`≤50 000 rows/transaction`, oldest-first, resumable, idempotent).

### 13.2 Required guard (must be implemented, not asserted)

For candidate partition `P` of table `T` with class cutoff `C`:

1. **Expiry**: `NOT EXISTS (SELECT 1 FROM P WHERE collected_at >= C)` (or
   `at >= C` for `admin_audit`). Equivalently `max(collected_at) < C` when `P` is
   non-empty; the `NOT EXISTS` form is normative because it also holds for an
   empty partition.
2. **Archive protection**: `NOT EXISTS` any row in `P` whose `event_id` belongs
   to an archived event with `archived_at + 30 d > now` (policy B) — Under
   policy A the archive check is computed and **logged** for A/B switch safety
   but does **not** block the drop; blocking under policy A would make policy A
   stricter than the frozen policy.
3. **Purge/quarantine**: no `purge_ops` row for an affected event in
   `purging|mapping|finalizing`; no restore/quarantine in progress; no backup
   snapshot depending on the partition.
4. **Graveyard/tombstone**: `purge_tombstones`/`event_graveyard` rows are never
   inside a droppable partition (they are non-partitioned by design).
5. On drop: write an audit record and a retention-run row with the partition
   name, row count and the guard query results; a drop without those records is
   a defect.

### 13.3 What this prevents

- Dropping an active event's history because it shares a month with an expired
  event (cross-event partition mixing is normal and dangerous).
- Dropping an archived event's tail before `T + 30 d`.
- Resurrecting purged data: dropping a partition is a *deletion*, never a
  retention shortcut for data still inside its contract window.
- Silent capacity relief that would later look like a retention change. **No
  retention value is relaxed by an aggressive drop**, and a drop is audited.

### 13.4 Policy status coupling

The design must keep A/B switchable: the guard reads the effective policy from
configuration/`event_catalog` state, never from a compile-time constant. Q-RET
remains PENDING; E4/E5 evidence must include both policies.

## 14. SQLite → PostgreSQL offline migration tool contract

| # | Property | Requirement |
| --- | --- | --- |
| M1 | **Source read-only** | the tool opens the SQLite source with `mode=ro` + `PRAGMA query_only`, never writes, never checkpoints, never sets WAL parameters; a copy is taken first (`VACUUM INTO` or file copy under a stopped service) and the copy's SHA-256 is recorded |
| M2 | **Integrity validation before any conversion** | `PRAGMA integrity_check`, `PRAGMA quick_check`, `PRAGMA foreign_key_check`, and `SchemaVersion == 17`. A failed check aborts with a non-zero exit and **no** target writes |
| M3 | **Typed conversion** | every column has an explicit mapping (§3 of `14`); integers range-checked against `MAX_NUMERIC` before `BIGINT` conversion; TEXT ids/hashes validated for canonical form; BLOB→`BYTEA` byte-exact; JSON validated then stored per the JSONB rule; `0/1` admin flags converted to `BOOLEAN` with an equivalence check |
| M4 | **Deterministic** | no `now()`, no randomness, no map iteration order; rows are streamed in primary-key order; the same input produces byte-identical canonical dumps and an identical per-table digest |
| M5 | **Resumable** | a `pg_migration_progress` table records `(table, last_pk, rows_copied, digest_state)` and commits per batch; re-running resumes without duplicating (all inserts are `ON CONFLICT DO NOTHING` over the source PK) |
| M6 | **Dry-run first** | `--dry-run` performs M2 + mapping validation + a **rollback-only** trial load into a scratch transaction/schema, prints per-table counts and digests, and **writes nothing durable**. A non-dry run requires the dry-run digest to match |
| M7 | **Canonical verification beyond row counts** | PK set equality, FK/unique re-validation, per-table canonical digest, timestamp/NULL/byte/JSON equivalence, security-state equivalence (`14` §5) |
| M8 | **No dual-write** | one-way cutover only. No trigger, CDC, logical replication or proxy that writes both stores; no "keep SQLite current" fallback. After cutover, SQLite is an immutable archive |
| M9 | **Rollback classes** | **Class 1 (no new writes yet)** — discard the PG target, SQLite remains authoritative, abort the cutover. **Class 2 (new writes exist)** — no reverse migration and no automatic downgrade: fix forward, or restore SQLite from its pre-cutover backup **and** reconcile the security ledger (§15.4) with Owner confirmation. The tool must be able to state which class it is in |
| M10 | **Session invalidation** | at cutover **all** admin sessions and pending pre-auth tokens are invalidated (rows preserved as `revoked_at`-stamped for audit, or dropped per policy) and `auth_epoch` is bumped; TOTP secrets/counters, recovery-code hashes and RBAC scopes are preserved, not reset |
| M11 | **No secret exposure** | the tool never prints row contents, never logs bind values, and its report contains counts/digests only |
| M12 | **Idempotence + rerun safety** | running the tool twice against the same source and target is a no-op after M7 passes |

Full CLI, verification list, rollback and acceptance matrix: `14`.

## 15. Backup, WAL/PITR, ledger, latestness and restore quarantine

### 15.1 Backup basis

- **Nightly base backup** (`pg_basebackup`, or an equivalent reviewed method)
  **plus continuous WAL archiving**. `archive_mode=on` with an `archive_command`
  that verifies the segment and fsyncs before reporting success; a failed
  archive halts WAL recycling (fail-closed, alarm) rather than silently losing
  recoverability.
- **Retention of backups and WAL** is bounded by the disk budget (`05` §4
  L136–149) and by Q-BACKUP; no off-host destination exists or is purchased
  until the Owner decides. Local: 2 verified copies (unchanged rule).
- **Verification**: `pg_verifybackup` on every base backup plus a restore-to-
  scratch **restore drill** at least once per phase, after every schema
  migration, and before production authorization (`05` §6.2 L199–200 retained).
- **Exclusions** unchanged: node private keys (never at center), tunnel token,
  master key, session/CSRF tokens (`05` §6.2 L196–198).

### 15.2 PITR scope

PITR target granularity is a **restore boundary**, not a new RPO promise:
- It must be stated as what was archived and verified, never as an assumed
  "we can go to any second".
- Q-BACKUP remains PENDING; the frozen minimum stands (`05` §6.1 L175–184):
  local/host-failure RPO 24 h, whole-VPS RPO = last owner off-host copy, and a
  weekly manual pull must be stated as **RPO 7 d**, not 24 h.

### 15.3 Independent security ledger (retained, strengthened)

The ledger is **not** a database table first. `security-ledger.jsonl` +
periodic signed checkpoints (center master key) remain the authority for
revocations, purges, restores and account changes (`05` §6.3 L217–248):

1. **Append + fsync the ledger before the corresponding DB transaction commits
   and before the admin response** (ordering unchanged from `05` §6.3 L225–232).
2. The in-database `security_ledger` table (schema v17 L202–210) is a **mirror
   for query convenience only**. Losing it loses nothing; losing the file means
   the restore is quarantined. An in-DB-only ledger would let PITR rewind
   revocations — forbidden.
3. Every base backup, every WAL archive set and every off-host copy includes the
   ledger file and the latest checkpoint; the manifest records `(seq, record_hash)`.
4. **Ledger replay after restore**: records newer than the backup are re-applied
   (at minimum all revocations/purges) before ingest is re-enabled.

### 15.4 Latestness and quarantine (normative)

- Latestness is `(seq, record_hash)` + a signature-verifying checkpoint. A chain
  that verifies proves only internal consistency and a known prefix — **never**
  that it is the newest state.
- **A valid but stale ledger forces quarantine.** If the restored database's
  ledger suffix or checkpoint is older than the newest valid ledger the operator
  can authenticate (or than the newest off-host copy), the restore **stays
  quarantined**: ingest disabled, no agent traffic, web in maintenance, no node
  permissions restored merely because the old backup verifies. Only an explicit
  Owner decision lifts it, and it is audited.
- Missing/unverifiable ledger ⇒ quarantine (fail-closed), unchanged.
- Restoring a backup that predates a purge requires explicit Owner confirmation
  and is audited; purged data may only reappear with that approval. The
  `event_graveyard` rows are non-partitioned, permanent, and must be restored
  from a source at least as new as the purge evidence — a restored graveyard
  older than the ledger's purge record keeps the event blocked.
- Restored identities whose revocation cannot be disproven are treated as
  revoked until proven otherwise.

## 16. Capacity model statement

> **No PostgreSQL capacity claim is made in this ADR.** There is no measured
> PostgreSQL row size, index amplification, WAL generation rate, autovacuum I/O,
> bloat rate, base-backup size, restore duration, p95 commit latency or 500-node
> result for the Center at `52939169`. Every such number is
> `UNMEASURED — requires E1/E4 evidence`.

What is frozen and unchanged: the **5 GiB / 10 GiB payload planning basis**
(`um-lt-capacity.md` L23–24), the retention quotas (`05` §4.1), the performance
targets (`06` §7.1 L188–199), and the rule that a miss is **reported, not
averaged away** (`06` §7.4 L214–222). The center must still refuse enrollment at
the hard quota rather than exhaust the disk.

What must be measured before any capacity statement: PG cluster size vs the
payload basis, WAL volume under ingest + retention + backup, bloat after a
30-day accelerated cycle, backup/restore duration and size, ingest p95 including
durable commit, and the 500-node stress. Until then, Q-SIZE and Q-HOST stay
PENDING and the 150-node/40 GB assumption is the planning default.

## 17. Acceptance requirements E0–E7 (summary)

Full matrix, evidence types and gate status: `14` §8.

| Gate | Requirement (short) | Status at this ADR |
| --- | --- | --- |
| **E0** | Authorization & scope: this directive recorded; frozen files byte-identical (SHA-256); no wire/contract change; no unauthorized edit | `NOT-RUN` (record exists in `12`; byte-identity proof at the final HEAD still to be produced) |
| **E1** | Migration correctness in isolation: v17 → PG conversion, canonical verification, dry-run/resume/idempotence | `NOT-RUN` |
| **E2** | Schema & transaction conformance: frozen vectors + negative contract + dedupe/high-water/partition-uniqueness + 40001/40P01 + ambiguous commit | `NOT-RUN` |
| **E3** | Durability: kill/crash/power-loss, commit-before-ACK, no UNLOGGED, config assertions | `NOT-RUN` |
| **E4** | Capacity/performance: load, soak, 500-node, measured size vs 5/10 GiB basis, p95 targets | `NOT-RUN` (all values UNMEASURED) |
| **E5** | Backup/restore/PITR + independent ledger + signed checkpoint + latestness + quarantine drill (incl. valid-but-stale ledger) | `NOT-RUN` |
| **E6** | Security: role matrix, `pg_hba`, SCRAM, no public listener, secret scan, SEC-16/19/20 re-expression | `NOT-RUN` |
| **E7** | Cutover & release: independent review PASS, exact-HEAD CI green, Owner merge + separate production authorization | `OWNER-DECISION-REQUIRED` |

**No gate may be marked PASS without bound evidence at the exact final HEAD**
(`14` §9). Nothing in this ADR is evidence.

## 18. Risks and mitigations

| # | Risk | Impact | Mitigation |
| --- | --- | --- | --- |
| R1 | Engine chosen before any Center PG measurement | capacity/durability claims could be unfounded | E1/E4 required before any capacity statement; quotas unchanged and fail-closed |
| R2 | One-way cutover with no reverse path | a late defect cannot be rolled back after new writes | Class-1 rollback window defined and time-boxed; SQLite pre-cutover backup retained; ledger reconciliation procedure rehearsed at E5 |
| R3 | Partitioning silently weakens report/nonce/seq/boot identity | duplicate or forged replay acceptance — a security regression | §12 rule; global non-partitioned enforcement; E2 uniqueness tests including cross-partition attempts |
| R4 | Partition drop deletes live/archive-protected history | data loss + retention-contract violation | §13 guard query + audit + dry-run report; E5 retention drill must attempt a forbidden drop and prove refusal |
| R5 | In-database ledger treated as authoritative | PITR rewinds revocations/purges | ledger file+checkpoint outside the DB, latestness rule, quarantine on stale ledger (§15.4) |
| R6 | Durability quietly weakened for performance | ACK lies about durability; frozen contract broken | §8 assertions + startup failure + E3 kill tests; `synchronous_commit` change is a contract-violating action |
| R7 | Role/credential sprawl or a superuser app role | blast radius grows beyond `umc_runtime` | §10.1 role table + E6 grant-matrix diff |
| R8 | WAL/bloat/backup growth exceeds the 40 GB envelope | disk exhaustion, degraded service | alarms unchanged (70/80/90/95 %), WAL bound, bounded retention, base-backup size budget; Q-SIZE decision if measured miss |
| R9 | Migration tool silently "fixes" data | corrupted/rewritten history, undetected | deterministic conversion, no coercion without a recorded equivalence check, abort on violation, digests |
| R10 | SQLite retired prematurely | no working backend during the transition | retirement is a target state, not a step: SQLite stays runnable and authoritative until E1–E4 pass and a cutover PR is authorized |
| R11 | Session resurrection across cutover | stale admin sessions survive a credential-state change | mandatory session invalidation + `auth_epoch` bump (M10), tested at E1/E6 |
| R12 | Identifier collision (two ADR-UM-005) | wrong decision cited in later work | §Identifier note: cite `ADR-UM-005-DB`; renumber at next authorized amendment |
| R13 | Unmerged scratch artifacts (e.g. a draft `schema_postgres.sql` generator in another worktree) mistaken for contract | unreviewed schema becomes de facto authority | baseline must be hand-reviewed in a merged PR; drafts are explicitly **not evidence** |

## 19. Consequences

1. The Center gains a **second systemd service, service user, data directory,
   port/socket, backup mechanism and upgrade path**. Operational surface grows;
   that cost is accepted by the directive and must be offset by a runbook
   (start/stop, health, WAL alarm, restore drill, credential rotation).
2. `02` ADR-UM-004 and `05` §5 become **historical**, but they are not deleted and
   not edited here; readers must use this ADR as the current Center-database
   decision. `05` §7 L262's "no PostgreSQL switch without a new owner-approved
   design" is satisfied **only when this PR is merged and `12` is on `main`**;
   while the register exists only in an open PR it is recorded as
   `NOT-RUN` in `14` E0.1, never as satisfied.
3. The storage interface boundary is now a **load-bearing contract**: any PG
   detail leaking into handlers, the query layer or the wire contract is a defect.
4. SQLite code becomes **migration-source-only**; deleting it is a separate,
   evidence-gated step after E1–E4, not a cleanup task.
5. Retention/quotas/capacity remain exactly as frozen until the Owner decides
   otherwise; PG does not buy disk, retention time, or an off-host destination.
6. Every claim in this document is a **contract**, not a result. The only honest
   status today is: design recorded, implementation and evidence **NOT-RUN**.

## 20. Change control

- Any change to a frozen file requires the separate frozen-contract revision
  process with independent review **before** implementation (`contracts/v1/README.md`
  L136–140); this ADR does not grant it.
- Any change to this ADR's decisions (engine, defaults, role model, partition
  rule, migration properties, ledger placement) requires a new dated amendment
  in `docs/um/um-127/` with Owner review, not an in-place edit of accepted text.
- Amendments that would relax durability (§8), global identity (§12), ledger
  authority (§15.3), retention/quota values (§9) or the acceptance rule (`14` §9)
  are **not permitted** under the current directive.