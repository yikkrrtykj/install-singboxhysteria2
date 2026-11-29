# PostgreSQL constraint extraction — UM contracts @ main 52939169 (2026-11-29)

Scratch note, not a contract. **No PostgreSQL Owner decision exists in this tree or `git log --all --grep=postgres`.**
All normative text still says "SQLite WAL first, PostgreSQL behind an explicit gate" (ADR‑UM‑004); PG-only runtime is
currently *unauthorized* (05 §7) and needs a new Owner-approved ADR + contract amendment.

## 1. Retention / quotas / numeric contract values (05 §1–§4; rev-7 LT capacity)

- **History**: active rolling **30d** by `collected_at` (policy-A basis). Policy B (recommended, **Q-RET PENDING**):
  archive at T keeps remaining history to **T+30d**, then delete until purge; one event ≤60d own history; overlap ≤2×
  active-only; open incidents never pruned; purge deletes at once + content-free **180d** tombstone; catalog row
  survives until purge.
- **Classes**: `report_dedupe` **8d**; `nonce_dedupe` **24h** unique `(node_id,nonce)`; `seq_dedupe` current gen last
  **256**; `boot_registry` last **8** gens (diagnostics only); `node_boot` persistent, sole boot authority;
  `node_keys` revocation record **30d** after purge; route mappings append-only with event (audit **180d**);
  `audit_log` **180d** (Q-AUD, ≥30d); ledger **180d**; enroll tokens deleted on use/expiry (TTL ≤**15min**, hash only);
  latest state removed **30d** after last report/retire; minute/protocol/client/history 30d/T+30.
- **Deletion/quotas**: hourly (min 15min), **≤50,000 rows/txn**, resumable, idempotent, oldest-first; soft+visible
  failures; disk-pressure order (7d clients→daily, 7d rollups→5min, stop summaries, latest+events only); never delete
  <24h; full `VACUUM` after large purge; alarms 70/80/90/95%. Active nodes **200** planning / hard **250** on ≥60GB /
  **150** on 40GB policy B; per event **100**; archived with data **10**; catalog **50**; overlap ≤2×; hard-limit
  enrollment refused (`quota_exceeded`).
- **Nested values**: spool **32MiB/7d**; payload age ≤7d; freshness ±**300s**; `collected_at ≤ sent_at+60s`; rotation
  expiry **300s**; `MAX_BOOT_GAP=65535`; `MAX_NUMERIC=2^63−2`; caps ≤**256KiB** compressed / **128KiB** decoded /
  **8KiB** enroll; client summaries top-**50**/node/hour; cadence 60s planning (rev-7 30–300s); rev-7 bucket
  **B∈[300,900]s**; `synchronous=FULL`.

## 2. Durable ACK / transaction / idempotence invariants (04 §5–§6, §13; 06 inv. 3–5)

- One durable txn per accepted report = data + `report_id` dedupe + nonce + boot/seq high-water; ACK only **after**
  commit; failure = `503 storage_unavailable`, no ACK, no partial state; no in-memory-only high-water; `accepted`
  survives OS/power loss (04 §6.2: WAL + `synchronous=FULL`, `NORMAL` rejected; 05 §6.1 RPO 0).
- `node_boot` is the sole generation authority: same gen needs same `boot_id`; `gen<highest` stale (never
  reactivated); `1≤gap≤65535` accepted (gap>1 audited), >65535 conflict. First accepted seq may be **>1**; `seq>last`
  accepted; `seq==last`+same fingerprint duplicate, different `sequence_conflict`; `seq<last` needs exact
  `seq_dedupe` row. First new-generation duplicate must atomically commit high-water + dedupe with **no second data
  write**.
- `report_id` idempotent across retries/restarts (same id, other hash → `report_conflict`); nonce unique 24h + full
  fingerprint; snapshot only if `collected_at` newer (else `stale_ignored`); metrics/events idempotent by
  `(node_id, report_id)`.
- Rotation persists `key_rotations` (`awaiting_proof/confirmed/aborted`, `expires_at`); old key revoked only after
  new-key proof, never on timer; every retry full header/signature/boot/seq/nonce validation, no high-water bypass.
  Enrollment active-on-commit (token + node/key/config one txn; lost response → `token_used` orphan); event/`node_class`
  bound by token scope, immutable; every telemetry row carries `event_id` (FK parent, SQL scope predicate).
  Numeric: canonical parse before signed-64 conversion; `next_seq:null` only at `MAX_NUMERIC`; NULL ≠ 0.

## 3. Security ledger (frozen 05 §6.3; 03 §9; 06 SEC‑34)

- Append-only `security-ledger.jsonl`: canonical JSON lines `{seq, at, actor, action closed enum, target closed,
  result, prev_hash, record_hash}`; `prev_hash` chains; hash=SHA-256(record without hash); **signed checkpoint** (center
  master key) over last seq/hash, periodic + each backup.
- **Ordering**: mutation appends + fsyncs ledger **before** DB commit and admin response; DB txn later records
  `audit_log`; crash between → idempotent retry from persisted seq; append idempotent by `(seq, record_hash)`; every
  backup/off-host copy includes ledger + checkpoint; manifest records seq/hash.
- **Latestness**: compare `(seq, record_hash)` + checkpoint; a verifying chain proves only internal consistency, not
  newest state; newest valid ledger (prefer off-host) wins.
- **Restore** starts **quarantined** (ingest off, no agent traffic); compare restored DB ledger suffix to newest
  ledger; missing/unverifiable → stay quarantined + Owner decision; replay newer events (min. revocations/purges)
  before ingest; fail-closed; pre-purge restore needs Owner confirmation + audit; unprovable revocations stay revoked.

## 4. Backup / restore / RPO / RTO / off-host / exclusions (05 §6)

- RPO/RTO (**Q-BACKUP PENDING**): crash/bad deploy RPO **0**, RTO <30min; same-VPS host/disk failure ≤24h if a verified
  backup restores, RTO ≤2h; whole-VPS loss to be agreed — daily encrypted push/pull if ≤24h; weekly manual pull ⇒
  **RPO 7d** stated as such; RTO ≤1 business day. Frozen minimum: local RPO 24h; whole-VPS RPO = last off-host copy.
- Mechanics: nightly + pre-migration SQLite backup (`VACUUM INTO`/backup API), `integrity_check`/`quick_check` +
  schema/table-shape check, SHA-256 manifest, compressed, encrypted before leaving host (owner key); 2 local verified
  compressed copies ≤6GB at 200 nodes; off-host write-only credential, never VPS/root; failures reported. Restore drill
  ≥once per UM-E phase, after every schema migration, before production authorization.
- Exclusions: node private keys, tunnel token, master key, session/CSRF tokens; TOTP secrets DB-encrypted with the
  master key, so restore needs the separately stored key.
- PITR is not a contract concept: only "restore is a point-in-time rollback" motivates ledger quarantine; no
  WAL-archive/PITR RPO, retention or drill is defined.

## 5. Capacity basis and original acceptance method

- Rev-5 model (05 §4): 10 events, 200 nodes ceiling (500-node stress), 2 protocols/node typical (max 4), 60s cadence,
  top-50 device_ref/node/hour, ~120B/row; ≈5,570 rows/day/node → 1.11M/day at 200 nodes = 33.4M rows/30d ≈5–6GB; plus
  report_dedupe ~0.5–0.8GB, nonce ~0.1, seq/boot ~0.05, audit ≤0.1, ledger <0.05, WAL ≤1, VACUUM temp up to 1× DB,
  backups 35–45% each. Policy A ≈7–8GB; policy B ≤2× ≈12–14GB DB. 40GB arithmetic: 14 DB +14 VACUUM +6 backup +1 WAL
  +8 OS = **43GB >40GB** ⇒ **150-node** ceiling on 40GB policy B; 200 nodes needs larger disk (**Q-SIZE**) or policy A;
  500-node stress is a PG/disk gate.
- Frozen planning units (B2 clarification C3): **5GiB** active-only payload basis, **10GiB** active+archived overlap
  (2×), 1GiB=1,073,741,824B — payload planning units, explicitly **not** SQLite file/disk hard limits.
- Rev-7 measured (evidence §3, SQLite `dbstat` incl. indexes, 150 nodes/30d/30s): stable 2-in 0.36GiB, stable 8-in
  **1.40GiB**, churn 4 epochs/window 2-in 0.79GiB, churn 8-in **3.10GiB**; rev-5 base projection ≈**13.5GiB** ⇒
  combined active ≈**16.6GiB**, 2× overlap ≈33GiB; explicitly *not* a capacity PASS.
- **Acceptance**: estimates "to be measured by UM-B/UM-E" via synthetic harness + 30-day DB generator (scenarios
  S1–S8 + S9 disconnect/restart/lost-ACK/revocation); targets are gates, misses reported not averaged. UM-E owns
  accelerated 30-day retention + restore/ledger drill, disk pressure, backup theft/restore, load/soak; 500-node stress
  "passes or PostgreSQL gate opens" (06 §7.1; 05 §5); no capacity PASS exists.

## 6. Owner decisions @ 52939169

- **PENDING**: all 18 Q-* except Q-DATA (incl. Q-HOST, Q-SIZE, Q-RET, Q-AUD, Q-BACKUP, Q-LEDGER, Q-AGENT-OS, Q-HA,
  Q-TECH "SQLite WAL FULL"), plus OD-P5, OD-R4.
- **PARTIAL** (2026-11-27): Q-DATA — Windows R1 architecture only; Linux `singbox_api` disabled.
- **APPROVED limited**: OD-P3 R1 architecture, OD-P7 service account (`NT SERVICE\um-agent`, Session 0, DPAPI
  CurrentUser); **R1 production HOLD**, production account policy pending.
- **DIRECTION-ACCEPTED/frozen in rev-5** (not APPROVED): OD-R1/R2/R3/R6; OD-P1/P2/P4/P6/P8. **FROZEN**: rev-6
  power-loss overlay (+PR #132 conditional merge auth); rev-7 (PR #135 `8a3759ba`, contract only); OD-LT-01..08/18/19
  decided, OD-LT-09..17 "decisions requested".

## 7. Frozen files that must not be edited

- `docs/um/um-a/04-node-protocol-v1.md` (rev-5 base, commit `048fc170…`), `.rev6.md`, `.rev7.md`;
  `docs/um/contracts/v1/*` rev-5 schemas/examples/vectors; `contracts/v1/rev7/*` (byte-identical to PR #135 merge
  `834d9961`). Rev-6 §0.3, rev-7 §0.3, `contracts/v1/README` (change needs independent review **before**
  implementation), `um-lt-owner-decisions` §3.5, H-LT-02: rev-5/6/7 files must not be edited/deleted.
- Design-freeze/frozen values: `um-a/02`, `03`, `05`, `06`; `um-lt-*` docs (PUBLISHED/FROZEN rev-7).

## 8. Statements a PostgreSQL decision must amend (exact cites)

- `02` **ADR-UM-004 L94–118**: "Database: SQLite WAL first, PostgreSQL behind an explicit gate"; WAL/single
  writer/`modernc.org/sqlite`, `journal_mode=WAL`, `synchronous=FULL`, checkpoints, `VACUUM`; why-not **L108–112**;
  gate **L114–118**. `02` **ADR-UM-007 L187–188** no new service/database without new ADR; **L211–213** driver fallback.
- `05` **§5 L157–169** gate (>50 writes/s 1h, DB >24GB, p95 commit >50ms, concurrent writers, HA, SQLite corruption);
  **§4 L81–155** SQLite/WAL/VACUUM budget; **§3.6 L77–79** full `VACUUM`/`auto_vacuum`; **§6.2 L186–200** SQLite
  backup/`integrity_check`/table shape; **§7 L259–264** non-goal L262.
- `06` **SEC‑19 L72** same-process DB; **§7.1 L188–199** 2C4G/40GB, "30-day DB ≤14GB", "500-node stress passes or
  PostgreSQL gate opens".
- `03` **L15/L34/L118/L131** SQLite WAL/0600/"storage interface (SQLite v1)"/"SQLite files"; **L142–152** process
  isolation NOT claimed, single writer "for SQLite"; **§11** systemd `ReadWritePaths=/var/lib/um-center`.
- `04` **§6.2 L428–434** `journal_mode=WAL`, `synchronous=FULL`; **§13 L956–999 "SQLite storage semantics"** —
  INTEGER/CHECK L982–990, one WAL txn L991–994, conformance L995–999 (*SQLite* affinities/CHECKs, "SQLite round-trip").
- `contracts/v1/README` **L72–75** `boot_gen`/`seq` "stored as SQLite INTEGER".
- Implementation/LT artifacts (not frozen, violating evidence): `um-lt-capacity` L15–27/L70–72/L199/L209–216 (schema
  v13 SQLite WAL FULL STRICT, gate, VACUUM/backup); `um-center.service.example` `-db .../center.db`;
  `um-c-runbook.md` L161–171 (older binaries refuse newer schema); `schema.go` `SchemaVersion=17` L46/fail-closed
  L1085–1088.

## 9. What a PostgreSQL-only runtime would violate (frozen)

1. **Authorization**: ADR-UM-004/05 §5/§7 forbid a switch without new Owner-approved design + reviewed phase.
2. **Storage/durability/backup wording**: 04 §13.4/§13.6 + README require SQLite INTEGER/CHECK and SQLite round-trip
   tests; 04 §6.2/§13.5 name `synchronous=FULL`; 05 §6.2 freezes SQLite backup + checks + manifest. PG equivalents must
   be restated (BIGINT, `synchronous_commit`/`fsync`, base-backup/PITR format).
3. **Ledger**: frozen file+checkpoints must stay **outside** the restored DB; an in-DB ledger (current implementation)
   lets PITR rewind revocations/purges and violates §6.3 latestness/quarantine.
4. **VACUUM/disk sizing**: 05 §3.6/§4/§6 assume SQLite VACUUM temp/`auto_vacuum`/WAL and 40GB/150-node arithmetic;
   PG WAL/autovacuum/bloat/backup sizing changes Q-SIZE/Q-HOST.
5. **Process/HA/deploy/versioning**: 03 L142–152 no process isolation/one writer (PG replicas trigger 05 §5 HA gate +
   pending Q-HA); ADR-UM-001/005 single static binary/no containers (PG = second service/user/port; SEC‑16/19/20
   blast radius, `ReadWritePaths`); PG needs its own schema baseline/rollback with same fail-closed newer-schema check.
6. **Restore quarantine** is defined around "the restored DB backup's ledger suffix"; PITR changes granularity, not the
   requirement — restate for WAL-replay boundaries.

## 10. Contradictions / ambiguities for Owner

A. **No PostgreSQL decision record exists.** Need an explicit Owner decision (PG-only vs PG-behind-gate) + amendment
   path for all §8 items.
B. **Ledger contract vs implementation**: frozen file+checkpoints+fsync-before-commit vs current hash-chained
   `security_ledger` DB table (same txn, no signed checkpoint/file — a known B2 limitation).
C. **Q-RET**: policy B is recommended/PENDING yet B2 already implements policy-B archive tail; rev-7 capacity uses
   "30d active (policy-A basis)" while implementation enforces B. Retention/quota values are not approved.
D. **Q-SIZE/Q-HOST**: 150-node/40GB is a SQLite VACUUM/backup-overlap consequence, not PG sizing; 200/250-node quotas,
   500-node gate and RAM/WAL/autovacuum budgets must be re-based; UM-E capacity still "report only" (16.6 vs 5GiB).
E. **Q-BACKUP/Q-LEDGER**: whole-VPS RPO, off-host key custody, PITR, offsite ledger and PG restore drill undecided;
   RPO‑0-for-crash needs a PG restatement.
F. **Q-HA**: 05 §5 lists HA/replicas as a migration trigger but Q-HA says single center/no HA — PG HA is not a side
   effect.
G. Doc/impl mismatches: rev-7 planning default B=300s vs measured 900s buckets; docs say schema v13/v15/v17 (code =
   v17); B2 quota 150 total vs 05 table 200 planning/250 hard on ≥60GB.
H. "2 events" in capacity material is only the UM-D perf dataset (2/300 nodes), not a quota; frozen quotas are 10
   events/10 archived/50 catalog.
I. PITR absent from all contracts; if adopted, quarantine must define WAL/PITR-boundary vs ledger-suffix reconciliation
   (currently only backup-suffix comparison).
