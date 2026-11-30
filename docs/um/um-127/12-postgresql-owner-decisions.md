# UM-127 12 — Owner decision register: PostgreSQL directive (2026-11-29)

- Record date: **2026-11-29** (Europe/Istanbul).
- Decision source: **formal Owner directive of 2026-11-29** on the Center
  database, issued against the UM-127 baseline at `main` `52939169` (merge of
  PR #138) and recorded in this worktree (`docs/um-127-postgresql-architecture`).
- Status of the recorded items: **APPROVED** within the exact scope of §1.
- **This is an architecture/storage-engine decision. It is NOT a production
  deployment authorization, NOT a capacity approval, NOT a retention or quota
  change, and NOT a merge authorization for any implementation PR.

**Conditional-merge authorization (verbatim scope).** The same 2026-11-29
directive authorizes a conditional merge of THIS contract PR only, subject to all
of: (a) the approved PostgreSQL direction recorded in §1; (b) no weakening of any
existing security or data contract; (c) no unauthorized change to retention
periods or production quotas; (d) independent review PASS; (e) CI PASS; (f) no
unresolved blocking problems. Merge must use a normal Merge Commit (no squash,
no rebase, no force, no direct main push, no protection bypass) followed by
exact-main verification. This authorization covers the contract PR **only**: the
UM-E implementation PR remains Draft and requires a separate final Owner
authorization.
- Supersedes as an authorization mechanism: `docs/um/um-a/02-technology-selection-adr.md`
  **ADR-UM-004 (L94–118)** and `docs/um/um-a/05-retention-capacity-backup.md`
  **§5 (L157–169)** — for the Center database only. The wire protocol revisions
  rev-5 / rev-6 / rev-7 are **unchanged**.
- Companion documents: [11-postgresql-architecture-adr.md](11-postgresql-architecture-adr.md)
  (the ADR), [13-postgresql-storage-and-transaction-semantics.md](13-postgresql-storage-and-transaction-semantics.md),
  [14-postgresql-migration-and-acceptance-matrix.md](14-postgresql-migration-and-acceptance-matrix.md).
- Vocabulary (unchanged from [05-owner-decisions.md](05-owner-decisions.md) L5–9):
  `PENDING` = no explicit Owner decision; `DIRECTION-ACCEPTED` = direction
  accepted, **not** approval; `APPROVED` = explicitly approved within a stated
  scope; `HOLD` = blocked on a prior gate. `APPROVED` here **never** means
  "implementation may proceed past its own gate", and never means merge,
  deploy or production.

## 1. The directive, verbatim in bullet form (status: APPROVED)

### 1.1 Center backend and database engine

- **Center backend: Go.**
- **Center database: PostgreSQL as the single final database.**
- **SQLite Center runtime is being retired** — it is **not** dual-maintained and
  there is **no long-term dual-write**.
- Go driver **`pgx/v5`**, connection pool **`pgxpool`**.
- **Single PostgreSQL instance** initially.

### 1.2 Explicitly NOT introduced by this directive

- **No TimescaleDB.**
- **No Redis.**
- **No ClickHouse.**
- **No InfluxDB.**
- **No Kubernetes.**
- **No PostgreSQL HA cluster.**
- **No multi-center.**
- **No distributed queue.**

### 1.3 Adjacent programs

- **VPS Monitor later migrates to Go (UM-G2)** — **out of scope now**.
- **VPS local storage stays SQLite / lightweight.**
- **Agents keep Go + durable spool.**

### 1.4 Immovables — must NOT be weakened

- **Frozen rev-5 / rev-6 / rev-7 wire protocols.**
- **Ed25519 / canonical signing.**
- **Report identity.**
- **Dedupe** (`report_id`, `(node_id, nonce)`, `(node_id, boot_gen, boot_id, seq)`).
- **High-water** (boot generation / last seq, `node_boot` as sole authority).
- **Durable ACK-after-commit.**
- **RBAC / auth / TOTP / session / CSRF.**
- **Purge confirmation.**
- **UM-LT lower-bound / `source_epoch` semantics.**
- **All UM-D features.**
- **All `docs/um/um-lt-*` contracts.**

### 1.5 Durability floor — no new backend may weaken durability

- **No `fsync` off.**
- **No `synchronous_commit` off.**
- **No `UNLOGGED` data tables.**
- **No ACK-before-commit.**

### 1.6 Retention / quota / capacity — not relaxed by this ADR

- **Retention/quota/capacity contracts must NOT be relaxed** by this decision.
- **Policy-B values stay as-is** until the Owner decides otherwise.
- **The 5 GiB active / 10 GiB overlap planning basis stays as-is** until the
  Owner decides otherwise.

### 1.7 What PostgreSQL approval does NOT approve

- **Does NOT approve more disk.**
- **Does NOT approve shorter retention.**
- **Does NOT approve larger quotas.**
- **Does NOT approve off-host storage purchase.**
- **Does NOT approve PG HA.**
- **Does NOT approve real R1.**
- **Does NOT approve production deployment.**

## 2. What this decision formally changes (and only this)

| Changed | From | To | Governing doc |
| --- | --- | --- | --- |
| Center database engine | SQLite WAL (single writer) behind an unopened PG gate | PostgreSQL 17, single local instance | `11` §2 D1–D4 |
| Center data path | `database/sql` + `modernc.org/sqlite` | `pgx/v5` + `pgxpool` | `11` §6.1 |
| Center durability expression | `PRAGMA journal_mode=WAL` + `synchronous=FULL` | `wal_level>=replica` + `synchronous_commit=on` + `fsync=on` + `full_page_writes=on` | `11` §8 |
| Center schema versioning | SQLite `SchemaVersion` migrations | forward-only integer PG migrations, fail-closed on newer | `11` §6.1 |
| Center backup | `VACUUM INTO` + `integrity_check` | base backup + WAL archiving + PITR + `pg_verifybackup` | `11` §15 |
| Center maintenance | `VACUUM`/`auto_vacuum` | autovacuum/ANALYZE/bloat/checkpoint policy; `VACUUM FULL` only in an approved window | `13` §11 |
| Center backend gate | `05` §5 measurable triggers | retired as an authorization mechanism; retained as diagnostics | `11` §4.2 B1 |

## 3. Items explicitly NOT approved (must not be inferred, assumed or scheduled)

Each row is a **binding prohibition** until a separate Owner decision is recorded
in a new dated amendment. "Not approved" includes "not implied by the PostgreSQL
decision".

| # | Item | Why it is not approved | Where the constraint lives |
| --- | --- | --- | --- |
| N1 | **Production quota increase** (active nodes, per-event nodes, archived events, catalog size, overlap cap) | PostgreSQL does not create disk; quotas are capacity-contract values | `05` §4.1 L118–128; `11` §9.4 |
| N2 | **Retention shortening** (30-day active, 8 d dedupe, 24 h nonce, 180 d audit/ledger, tombstone 180 d) | retention values are frozen owner-decision material; Q-RET PENDING | `05` §1–§2; `11` §9.1 |
| N3 | **Cadence change** (agent report cadence / bucket `B`) | runtime parameter, OD-P5 / OD-LT-12 territory | `05` §4 L81–88; `um-lt-capacity.md` §4 |
| N4 | **Bigger server purchase** (disk/RAM/CPU/host) | Q-SIZE and Q-HOST are PENDING; no purchase is authorized by any UM document | `05` §4 L105–116; `05` L16 |
| N5 | **Real off-host destination** (backup push/pull target, credential, storage account) | Q-BACKUP PENDING; the Center may not hold an off-host credential | `05` §6.1 L173–184, §6.2 L192–195 |
| N6 | **PostgreSQL HA** (standby, streaming replication, failover manager, load-balanced replicas) | single instance is the decided baseline; HA is a new ADR | `11` §2 D3, §7 |
| N7 | **Real R1** (write-capable Mihomo controller credential enabled on a real terminal) | 2026-11-27 limited approval was architecture-only with production HOLD | `10-owner-decisions-rev6.md` §1; `05-owner-decisions.md` Q-DATA/OD-P3 |
| N8 | **Production deployment** (any live Center, cutover on a real host, credential issuance, Cloudflare/VPS provisioning) | production remains HOLD under every UM gate | `04-implementation-plan.md` §4 G-6; `README.md` §5 |
| N9 | TimescaleDB / Redis / ClickHouse / InfluxDB / Kubernetes / multi-center / distributed queue | explicitly excluded by the directive itself | §1.2 above; `11` §7 |
| N10 | Dual-write / dual-maintenance of SQLite and PostgreSQL | explicitly excluded; retirement is the target state | §1.1 above; `11` §14 M8 |
| N11 | Weakening durability for performance (`synchronous_commit` off/local, `fsync` off, `UNLOGGED` data, `wal_level=minimal`, commit_delay-based optimistic ACK) | expressly forbidden by the directive | §1.5 above; `11` §8 U1–U9 |
| N12 | Any change to frozen wire protocols, contracts, vectors, negative cases, UM-LT semantics, UM-D behaviour | out of scope of a storage decision | §1.4 above; `11` §4.8 |
| N13 | Deletion of the SQLite storage path or its tests before E1–E4 evidence | retirement is a target state, not a cleanup step | `11` §18 R10, §19.4 |

## 4. Prior decisions that remain PENDING (unchanged by this record)

The 2026-11-29 directive decides the **engine**. It does **not** decide the
following, and none of them may be treated as approved because PG is now chosen.

| ID | Question | Status after 2026-11-29 | Note |
| --- | --- | --- | --- |
| **Q-RET** | Retention policy: A vs B + overlap cap | **PENDING** | Policy B is still *recommended*, not approved. The PG design must keep A/B switchable and must not encode B as the only legal state (`11` §13.4). The archive tail `T + 30 d`, the ≤60 d per-event ceiling and the ≤2× overlap cap are recommendations. |
| **Q-SIZE** | Disk size / policy-B quota arithmetic | **PENDING** | 40 GB + policy B ⇒ ~150 nodes is unchanged. PG WAL/bloat/backup sizing terms are `UNMEASURED — requires E1/E4 evidence`. The 150-node assumption is the planning default; it is not a measured result. |
| **Q-HOST** | Center host spec / OS | **PENDING** | 2C4G/40 GB Ubuntu 24.04 remains the planning default. A second service (PostgreSQL) changes RAM/IO expectations, which have **not** been measured. |
| **Q-BACKUP** | Backup/RPO/RTO incl. whole-VPS loss | **PENDING** | Frozen minimum stands: local/host-failure RPO 24 h, whole-VPS RPO = last off-host copy, weekly manual pull must be stated as RPO 7 d. PITR exists as a mechanism, not as an approved RPO promise. Restore drills remain required. |
| **Q-LEDGER** | Security-ledger off-host handling | **PENDING** | The ledger stays a file + signed checkpoints outside the database and outside every restore. A valid-but-stale ledger forces quarantine. Off-host ledger custody is undecided. |
| **Q-HA** | Availability model | **PENDING** | Single center, no HA. PostgreSQL approval does **not** create HA: one instance, no standby, no failover. A replica requirement would be a new ADR. |
| **OD-P5** | `stale_after_s` default, cadence, metrics in v1 | **PENDING (run-time parameter)** | Untouched by this decision. `stale_after` default suggestion `max(180, 3×cadence)` remains a suggestion. |
| **OD-P7** | Windows Agent run account / secret storage | **PENDING (production policy)** | The 2026-11-27 limited approval (virtual service account `NT SERVICE\um-agent`, Session 0, DPAPI CurrentUser, no `LocalSystem`, no DPAPI LocalMachine fallback) stands as **architecture**; the final production account/credential policy is still pending. Untouched by this decision. |

Also still PENDING from the rev-5 register and **not** resolved here: the
remaining Q-* items (`05-owner-decisions.md` §A), `OD-R4` (gap-audit thresholds),
and `OD-P3` R1 **production** enablement. **Q-TECH** is now **partially decided**:
its database component ("SQLite WAL FULL") is superseded by this directive; its
Go and Vue3/TS/Vite/uPlot components stand as recorded.

## 5. Evidence status of this decision

- **What exists:** this register, the directive's bullet record above, and the
  ADR's contract statements. That is authorization text.
- **What does not exist:** any PostgreSQL measurement, migration run, restore
  drill, security test, load test, CI run or review record for the Center on
  PostgreSQL. All E0–E7 gates are `NOT-RUN` or `OWNER-DECISION-REQUIRED`
  (`14` §8).
- **No claim is made** that PG is faster, smaller, safer or more available than
  SQLite for this workload. The directive selects it; measurements do not exist.
- The frozen-file byte-identity proof (E0) must be produced at the exact final
  HEAD by the integrating PR; it is not asserted here.

## 6. Approval discipline (binding on all Coding AI, unchanged in force)

1. Nothing in this register may be upgraded, broadened or restated as a stronger
   approval by an implementation PR, comment, checklist or commit message.
2. A single approval (including this one) is **not** merge, sync, deployment or
   production authorization; those gates are independent
   ([05-owner-decisions.md](05-owner-decisions.md) §E, §G rule 3).
3. Any relaxation of durability, global identity, ledger authority, retention or
   quotas requires a **new dated Owner amendment** in this directory — and the
   current directive forbids the first four outright.
4. Numbers that are not measured must be written
   `UNMEASURED — requires E1/E4 evidence`. A prose estimate may be labeled an
   estimate; it may never be presented as a measurement, a PASS or a result.
5. This record becomes binding on the published baseline only through the normal
   merge process on a reviewed PR. Until then it is an Open/Draft amendment whose
   authority derives from the Owner directive text in §1 — not from being merged.