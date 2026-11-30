# UM-127 14 — PostgreSQL migration and acceptance matrix

- Status: **PROPOSED contract** for the SQLite v17 → PostgreSQL conversion and for
  the E0–E7 acceptance gates. Authorized by the 2026-11-29 Owner directive
  ([12](12-postgresql-owner-decisions.md)); architecture in
  [11](11-postgresql-architecture-adr.md); storage/transaction rules in
  [13](13-postgresql-storage-and-transaction-semantics.md).
- **Nothing in this document is evidence.** Every gate below is `NOT-RUN` or
  `OWNER-DECISION-REQUIRED`. **No gate may be marked PASS without bound evidence
  at the exact final HEAD** (§9).
- Source schema: `um/internal/store/schema.go` `SchemaVersion = 17` (L46),
  migrations L84–939, final migration v17 L892–938 (view recreation). Frozen
  contracts: rev-5/rev-6/rev-7, `docs/um/contracts/v1/**` — **not modified**.
- Target schema name in examples: PostgreSQL schema `umc`, database `um_center`.

## 1. Conversion principles

1. **The SQLite database is the source of truth until cutover.** The tool is
   read-only against it (`mode=ro`, `PRAGMA query_only=1`) and never mutates,
   checkpoints or reconfigures it.
2. **One-way, offline.** No dual-write, no CDC, no triggers feeding SQLite, no
   reverse migration (`11` §14 M8). Cutover is a stopped-service operation.
3. **Deterministic and verifiable.** Same source ⇒ same target bytes for a
   canonical dump, same per-table digests. Verification is **canonical**, not
   row counts (§5).
4. **No silent repair.** A value that violates a PG constraint aborts the run
   with the offending row's primary key and a closed reason. The tool never
   coerces, defaults, truncates or skips.
5. **Typed conversion only.** No `CAST(x AS TEXT)` round-trips for numbers, no
   `text::jsonb` trust for identity fields, no timestamp re-derivation from a
   string.

## 2. Table mapping (SQLite v17 → PostgreSQL)

Legend — **Retention class** uses `05` §2 vocabulary; where the implementation
uses a different table name than the doc-05 class name, the doc-05 class is given
in parentheses. **Key change** = PK/unique/FK difference required by PostgreSQL
(partitioning or FK rules). "None" means the SQLite keys survive unchanged.
`BIGINT` = SQLite `INTEGER` (signed 64-bit) → PG `BIGINT`. `IDENTITY` = SQLite
`INTEGER PRIMARY KEY AUTOINCREMENT` → PG `BIGINT GENERATED ALWAYS AS IDENTITY`.

| # | SQLite table (schema.go ref) | Destination | Partitioning | Key changes | NULL / type notes | Retention class |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `schema_migrations` (L1075) | `pg_schema_migrations` | — | PG keeps integer `version` PK; adds `applied_at BIGINT`, `description TEXT` | No AUTOINCREMENT; migration rows are inserted by the runner | current |
| 2 | `nodes` (L88) | `umc.nodes` | — | PK `node_id TEXT` unchanged; **keep** the `event_id` index set | `BIGINT` timestamps; `retired_at`, `last_seen_at`, `last_agent_version_at` nullable (`NULL`=never); `node_class` CHECK closed set, immutable | with node identity; **never retention-deleted** (deleting a row would destroy the identity/revocation anchor that `node_boot`, `node_keys` and the FK graph depend on; `05` §2 defines no `nodes` retention class) |
| 3 | `node_keys` (L98) | `umc.node_keys` | — | PK `key_id`; FK `node_id → nodes` (**real FK**: not partitioned) | `created_at`/`activated_at`/`revoked_at` nullable (`NULL`≠epoch 0); `public_key` TEXT canonical encoding | with node identity; revocation record 30 d after purge |
| 4 | `key_rotations` (L109) | `umc.key_rotations` | — | PK `(node_id, nonce)`; adds `new_public_key`, `response_json`, `confirmed_at` from v3 | `state` closed-enum TEXT; `expires_at` nullable; `response_json` **JSONB projection only** (never identity, `13` §2.5) | with node/key identity |
| 5 | `enroll_tokens` (L121) | `umc.enroll_tokens` | — | PK `token_hash TEXT`; adds `created_at`, `revoked_at` (v9) | `event_id`/`node_class` nullable (legacy tokens pre-scope stay NULL, never `''`); `used_at` nullable | deleted on use/expiry (hash only) |
| 6 | `node_boot` (L130/237) | `umc.node_boot` | — | PK `node_id`; FK → `nodes` | `highest_gen`/`last_seq` `BIGINT` with `CHECK (1 … 9223372036854775806)`; `last_fingerprint` nullable; **sole generation authority** | current only, persistent |
| 7 | `seq_dedupe` (L140/250) | `umc.seq_dedupe` | — | PK `(node_id, boot_gen, boot_id, seq)` | `BIGINT` gen/seq with the same CHECKs; `fingerprint` TEXT NOT NULL | current generation, last 256 per node |
| 8 | `nonce_dedupe` (L151) | `umc.nonce_dedupe` | — | PK `(node_id, nonce)` — **global, non-partitioned** | `fingerprint` NOT NULL (full request fingerprint); `received_at` BIGINT | 24 h |
| 9 | `report_dedupe` (L160) | `umc.report_dedupe` | — | PK `(node_id, report_id)` — **global enforcement point for report identity** | `body_sha256` NOT NULL; `first_received_at` nullable, `last_received_at` NOT NULL | 8 d |
| 10 | `boot_registry` (L170/264) | `umc.boot_registry` | — | PK `(node_id, boot_gen, boot_id)` | `first_seen_at`/`last_seen_at`/`last_seq`/`state` nullable; **diagnostics only**, never an auth source | with node identity, last 8 generations |
| 11 | `route_mapping_versions` (L182/281) | `umc.route_mapping_versions` | — | PK `(event_id, windows_node_id, version)`; **add** global unique `(event_id, windows_node_id, effective_from)` (from SQLite v2 L292–293) | `version BIGINT`, `effective_from BIGINT`; append-only triggers (`13` §4) | with event history; never rewritten/deleted before purge |
| 12 | `route_mapping_entries` (L191/297) | `umc.route_mapping_entries` | — | PK `(event_id, windows_node_id, version, route_token)`; `route_token` CHECK limited to the four mappable tokens; **real FK** `target_node_id → nodes` | `direct`/`unknown` are structurally unrepresentable (SQLite v2 L301 does exactly this) | with event history |
| 13 | `security_ledger` (L202) | `umc.security_ledger` | — | PK `seq BIGINT` (SQLite `AUTOINCREMENT` → **not** IDENTITY: `seq` is supplied by the ledger file to stay idempotent) | Mirror only: `entry_hash`/`prev_hash` TEXT; authority is `security-ledger.jsonl` + checkpoint (`11` §15.3) | 180 d (mirror) |
| 14 | `report_activity` (L213) | `umc.report_activity` | — | PK `(node_id, report_id)` | `collected_at`/`received_at` nullable | 30 d (`retentionActivityWindow`, `store.go:138`/`:1087`; `05` §2 defines no separate class) |
| 15 | `node_configs` (L337) | `umc.node_configs` | — | PK `node_id`; FK → `nodes` | `sources_json`/`expected_inbound_tags_json` **JSONB projections**; `cadence_seconds` CHECK 30–300; `device_salt` TEXT | current only |
| 16 | `snapshots` (L350) | `umc.snapshots` | **yes**, by `collected_at` (monthly) | `id` IDENTITY; SQLite `UNIQUE(node_id, report_id)` **cannot** exist on the partitioned table → global enforcement via `report_dedupe` (`11` §12.2) | `payload_json` **BYTEA byte-exact**; `collected_at`/`received_at` BIGINT NOT NULL; `node_class` CHECK | 30 d rolling (policy B: archived event keeps remaining to `T+30 d`) |
| 17 | `node_latest` (L362) | `umc.node_latest` | — | PK `node_id`; FK → `nodes` | `snapshot_id` **cross-partition reference**: real FK unenforceable → recorded downgrade (§3.3), enforced by the ingest transaction | current; removed 30 d after last accepted report/retire |
| 18 | `report_metrics` (L372) | `umc.report_metrics` | **yes**, by `collected_at` | PK `(node_id, report_id)` → **cannot** be a PK on a partitioned table → PK becomes `(node_id, collected_at, report_id)` or IDENTITY + global dedupe via `report_dedupe`; decision recorded at E2 | `payload_json` BYTEA; no nullable metric is coerced to 0 | 30 d / `T+30 d` |
| 19 | `report_event_reports` (L462) | `umc.report_event_reports` | **yes**, by `collected_at` | PK `(node_id, report_id)` → same treatment as #18 | `payload_json` BYTEA (one validated copy per report, per v5 L462) | 30 d / `T+30 d` |
| 20 | `report_events` (L472) | `umc.report_events` | **yes**, by `collected_at` | `report_row_id` IDENTITY; SQLite `UNIQUE(node_id, report_id, event_id_json)` → partitioned alternative required (§3.2) | `severity` CHECK `info\|warning\|critical`; `details_json` JSONB projection inside the ≤2 KiB closed-detail cap; `event_at`/`collected_at` BIGINT | 30 d / `T+30 d`; open incidents never pruned |
| 21 | `retention_runs` (L411) | `umc.retention_runs` | — | `id` IDENTITY | `result_json` JSONB; every run row is the durable proof of what a batch did | current (bounded history) |
| 22 | `event_catalog` (L423) | `umc.event_catalog` | — | PK `event_id`; `state` CHECK `active\|archived`; v9 adds `display_name` | `archived_at`/`purge_after`/`data_purged_at` nullable; row survives its data until purge | until purge; catalog listing survives |
| 23 | `purge_tombstones` (L434) | `umc.purge_tombstones` | — | PK `event_id` | `counts_json` JSONB; `retain_until BIGINT`; **no content**, no payload | 180 d (content-free tombstone) |
| 24 | `retention_state` (L441) | `umc.retention_state` | — | PK `id` with `CHECK (id = 1)` singleton | `degraded`/`failure_count` per PG `BOOLEAN`/`BIGINT`; `last_run_at`/`last_error` nullable | current only |
| 25 | `capacity_state` (L449) | `umc.capacity_state` | — | PK `id` singleton `CHECK (id = 1)` | `version BIGINT` | current only |
| 26 | `purge_ops` (L501) | `umc.purge_ops` | — | PK `op_id`; **partial unique** `(event_id) WHERE state <> 'completed'` (v8 L565–566) — PG supports the same partial unique index | `state` CHECK `purging\|mapping\|finalizing\|completed`; `deleted_rows BIGINT DEFAULT 0`; `error TEXT` nullable | current (terminal ops pruned) |
| 27 | `event_graveyard` (L515) | `umc.event_graveyard` | — | PK `event_id` | `purged_at`/`op_id` NOT NULL; **permanent**, never retention-deleted | permanent |
| 28 | `node_config_history` (L535) | `umc.node_config_history` | — | `id` IDENTITY; unique `(node_id, config_version)` | `effective_from BIGINT`; JSONB projections as #15; append-only by missing write path | with event history |
| 29 | `admin_audit` (L573) | `umc.admin_audit` | **yes**, by `at` (monthly) — optional | `id` IDENTITY; PK stays `id` (partition key need not be PK) | `result` CHECK `ok\|denied\|error`; `detail`/`event_id`/`request_id` nullable; **no secret content** | 180 d (Q-AUD PENDING, never below 30 d) |
| 30 | `aliases` (L587) | `umc.aliases` | — | PK `(event_id, target_type, target_key)` | `target_type` CHECK `node\|device_ref\|route`; `version BIGINT` CHECK ≥1; `display_name` TEXT | with event |
| 31 | `purge_confirmations` (L608) | `umc.purge_confirmations` | — | PK `confirmation_id`; CHECK `(expires_at > issued_at)` and `(consumed_at IS NULL) = (consumed_by_op_id IS NULL)` — portable as-is | `action` CHECK `event_purge`; `state_fingerprint` TEXT; `consumed_at` nullable | short-lived (single-use receipt) |
| 32 | `umc_users` (L629) | `umc.umc_users` | — | PK `user_id`; **replace** `username TEXT UNIQUE COLLATE NOCASE` with `UNIQUE INDEX ON (lower(username))` (§4.2) | `password_hash` TEXT; `role` CHECK `platform_admin\|event_admin\|viewer`; `enabled` → `BOOLEAN`; `totp_secret` BYTEA (key-versioned envelope); `auth_epoch BIGINT`; counters `BIGINT` | users until deleted; sessions expire |
| 33 | `umc_user_event_scopes` (L644) | `umc.umc_user_event_scopes` | — | PK `(user_id, event_id)`; FK `user_id → umc_users` | SQLite used `ON DELETE CASCADE`; PG keeps cascade **only** here (user deletion is an audited admin action) | with user |
| 34 | `umc_preauth` (L650) | `umc.umc_preauth` | — | PK `token_hash` | `access_subject`/`access_issuer` TEXT; `csrf_hash` TEXT; **all tokens hashed, never plaintext** | minutes (expiry) |
| 35 | `umc_sessions` (L659) | `umc.umc_sessions` | — | PK `session_id_hash`; unique `public_id`; FK `user_id` | `state` CHECK `totp_pending\|totp_setup\|authenticated`; `pending_secret` BYTEA; `auth_epoch BIGINT`; `revoked_at` nullable | expire (idle + absolute) |
| 36 | `umc_recovery_codes` (L677) | `umc.umc_recovery_codes` | — | PK `(user_id, code_hash)`; FK | `used_at` nullable; hashed only | one-time |
| 37 | `umc_totp_counters` (L684) | `umc.umc_totp_counters` | — | PK `(user_id, counter)`; FK | `counter BIGINT`, `used_at BIGINT` — **single-use counter tracking must not regress** | bounded (age-pruned) |
| 38 | `umc_meta` (L706) | `umc.umc_meta` | — | PK `meta_key` | `meta_value` BYTEA (key/db consistency sentinel) | current only |
| 39 | `traffic_observation_reports` (L729) | `umc.traffic_observation_reports` | **yes**, by `collected_at` | `report_row_id` IDENTITY; SQLite `UNIQUE(node_id, report_id)` → global dedupe via `report_dedupe`; `snapshot_id` cross-partition reference downgraded (§3.3) | `source` CHECK `monitor_readonly_export`; `source_epoch` TEXT `length=32`; `sequence BIGINT` ≤ 2^53−1; `exactness` CHECK `lower_bound`; `availability`/`freshness` closed enums (not booleans); `rate_window_seconds` REAL nullable | 30 d / `T+30 d` (raw ring bounded) |
| 40 | `traffic_observations` (L762) | `umc.traffic_observations` | **yes** (with its parent) | `id` IDENTITY; FK `report_row_id → traffic_observation_reports` → unenforceable across partitions → recorded downgrade + transaction enforcement; child delete only via the single audited parent path | lower-bound byte counters `BIGINT` nullable (`NULL` = not observed, **never 0**); `quality` CHECK enum; `kind` CHECK `reality\|hysteria2\|other` | 30 d / `T+30 d`; `source_epoch` semantics frozen (UM-LT) |
| 41 | `traffic_observation_buckets` (L794) | `umc.traffic_observation_buckets` | **no** (bounded by `B ≥ 300 s` and 30 d) | `id` IDENTITY; `UNIQUE (node_id, inbound_tag, source_epoch, bucket_start)` kept as a real unique constraint | same type rules as #40; `bytes_estimate BIGINT ≥0`; **bucket semantics unchanged** (`B ∈ [300,900] s`, lower bound, no fabrication) | 30 d / `T+30 d` |
| — | view `traffic_history_view` (v17 L901–937) | `umc.traffic_history_view` | — | PG view over the two partitioned sets | **must** keep the v17 columns exactly, including `rate_window_seconds` present for raw rows and `NULL` for bucket rows (the honest-unknown rule) | inherits its sources' retention |

**Table count:** 41 tables (40 data/bookkeeping tables + migration bookkeeping) and
1 view. `archive_records` (v3 L400) was **dropped at v4** (L456) and is **not** a
migration target; `report_events_new`/`route_mapping_*_v2`/`node_boot_v2` etc.
(v2/v5 rebuild scaffolding) are transient and **not** migration targets.

## 3. PostgreSQL-specific structural consequences (must be decided at E1/E2)

### 3.1 Global identity is enforced outside partitions

`(node_id, report_id)`, `(node_id, nonce)`, `(node_id, boot_gen, boot_id, seq)`
and the `node_boot` high-water are enforced **only** by non-partitioned tables
(`11` §12.2). A partitioned payload table may carry a **non-unique** index on
`(node_id, report_id)` for query locality; that index is not an enforcement
point and must never be cited as one.

### 3.2 Partitioned unique constraints require the partition key

PG requires every unique index on a partitioned table to include the partition
key. Therefore:

| SQLite constraint | Survives as | Replacement enforcement |
| --- | --- | --- |
| `snapshots UNIQUE(node_id, report_id)` | `UNIQUE(node_id, collected_at, report_id)` at best — semantically weaker | `report_dedupe` PK (global) in the same transaction |
| `report_metrics PK(node_id, report_id)` | not portable | `report_dedupe` + a partition-local unique on `(node_id, collected_at, report_id)` |
| `report_event_reports PK(node_id, report_id)` | not portable | `report_dedupe` |
| `report_events UNIQUE(node_id, report_id, event_id_json)` | requires `collected_at` in the key, so the original three-column uniqueness cannot exist | **not fully portable** — the partitioned `report_event_reports` PK cannot enforce it either (row 19 of §2 is partitioned too). Recorded as an explicit downgrade (§3.3a): `report_dedupe` guarantees one accepted report per `(node_id, report_id)` for the dedupe window only (8 d), and **per-event de-duplication inside that report has no database constraint** — it is enforced solely by the ingest write path, which is a recorded gap, not an equivalence claim. E2 must prove a replayed events report cannot create duplicate `report_events` rows. |
| `traffic_observation_reports UNIQUE(node_id, report_id)` | requires `collected_at` | `report_dedupe` |

The E2 test must attempt an **identical report across two different partitions**
and prove it is rejected by the global table. If the only thing that would catch
it is a partition-local index, E2 **fails**.

### 3.3a Recorded uniqueness downgrade: dedupe window vs payload retention

On SQLite, `snapshots`, `report_metrics`, `report_event_reports` and
`traffic_observation_reports` each carry `UNIQUE(node_id, report_id)`, so a
replayed `report_id` is rejected for the whole payload retention period (30 d).
On PostgreSQL those constraints cannot exist on a partitioned table, so the only
global enforcement point is `report_dedupe`, which is pruned at **8 d**
(`report_dedupe` retention, `05` §2). For days 8–30 after acceptance, a replayed
`report_id` is therefore **not** rejected by a unique constraint.

This is a real, recorded downgrade — not a hidden one:

- **Scope:** only `report_id` replay after the dedupe row is pruned, and only for
  partitioned payload tables.
- **Mitigations that remain in force:** the nonce window (24 h) and the
  `seq_dedupe` exact-retry history (last 256 per generation) still reject the
  normal replay paths; a replayed report that reaches the payload path after 8 d
  produces an additional payload row rather than an authorization change.
- **No security fact depends on it:** revocation, rotation, high-water and the
  security ledger are unaffected; those live in non-partitioned tables or in the
  external ledger.
- **E2 must measure it:** resend a `report_id` whose `report_dedupe` row was
  pruned and record the observed outcome. If that outcome is "accepted as a new
  row", the E2 gate records it as a known downgrade; it must not be described as
  full report-identity equivalence.
- **Owner option:** keeping report identity for the full 30 d would require
  either a longer `report_dedupe` retention (a retention change → separate Owner
  decision) or a non-partitioned identity table at payload scale (a capacity
  cost). Neither is assumed here.

### 3.3 Recorded FK downgrades (explicit, not hidden)

| Reference | Why unenforceable | Compensation |
| --- | --- | --- |
| `node_latest.snapshot_id → snapshots(id)` | the parent has no unique constraint on `id` alone (a partitioned unique index must include the partition key), so there is no valid FK target | ingest transaction writes both; a periodic integrity query detects orphans; the reference is advisory and documented |
| `traffic_observations.report_row_id → traffic_observation_reports(report_row_id)` | partitioned parent | same-transaction write; parent/child delete is one audited retention/purge path; no `ON DELETE CASCADE` across partitions |
| `traffic_observation_reports.snapshot_id → snapshots(id)` | partitioned parent | same transaction |

Every downgrade is listed in the schema review notes of the migration PR and
asserted by the integrity query at E2. A downgrade discovered later without this
list is a defect.

### 3.4 Not all SQLite CHECKs are portable

- `typeof(x) = 'integer'` checks (v2 strict tables) are inherently SQLite-typed.
  The PG equivalent is the **column type itself** (`BIGINT`) plus the range CHECK.
  The migration must prove the same violations are impossible, and the E1 test
  must show a `'12'`-as-text insert fails (PG would coerce a literal `'12'` to
  `bigint`; the *handler* rejection is where the canonical-decimal rule lives, so
  the test asserts both: handler rejects non-canonical text, and a raw
  `INSERT … VALUES ('12')` into a `BIGINT` either fails or is impossible by grant
  — the grant half is what actually prevents it).
- `CHECK (typeof(collected_at) = 'integer')` → column `BIGINT NOT NULL`.
- `STRICT` table modifier → no PG equivalent; replaced by explicit column types
  plus bounded-length assertions (`length(col) <= N` / `pg_column_size(col) <= N`)
  where a length bound matters (never for numbers).

## 4. Migration tool CLI contract

Binary: `um-pg-migrate` (name is a contract; a differently named tool is a review
finding). Read-only with respect to SQLite. Exit codes: `0` success, `2` source
integrity/validation failure, `3` mapping/type violation, `4` verification
mismatch, `5` target/schema-version refusal, `6` operator abort.

```
um-pg-migrate \
  --source <path/to/center.db> \
  --source-sha256 <expected hex> \
  --target-dsn-file <0600 file containing the DSN> \
  --target-schema umc \
  [--dry-run] \
  [--resume] \
  [--tables <comma-separated subset, for staged validation>] \
  [--report <path/to/report.json>] \
  [--verify-only] \
  [--ledger-seq <expected last ledger seq>] \
  [--on-violation abort|report] \
  [--max-batch-rows <N>]
```

| Flag | Contract |
| --- | --- |
| `--source` | SQLite file; opened `mode=ro` + `query_only`. The tool **refuses** a source whose `SchemaVersion != 17` (exit 5) or whose `PRAGMA integrity_check` is not `ok` (exit 2) |
| `--source-sha256` | mandatory; a mismatch aborts before opening the target (prevents verifying the wrong file) |
| `--target-dsn-file` | the DSN never appears on the command line; the file is `0600` and its content is **never** printed, logged or included in the report |
| `--target-schema` | must be empty or an expected-incomplete target; a non-empty schema with a different applied version is refused (exit 5) |
| `--dry-run` | full validation + a **rollback-only** load into a scratch schema/transaction; prints per-table counts and digests; **writes nothing durable**; a non-dry run requires the dry-run digest to match |
| `--resume` | continues from `state.migration_progress`; without it, an interrupted run must be restarted from an empty target (never a silent partial merge) |
| `--tables` | staged validation only; a subset run can never be declared a complete migration |
| `--report` | JSON report: per-table read/inserted/skipped counts, digests, duration, tool version, **no row contents** |
| `--verify-only` | run §5 verification against an already-loaded target; does not load |
| `--ledger-seq` | expected ledger last `seq`; the tool compares the DB mirror's max `seq` and refuses on a mismatch (exit 4) — this is the pre-cutover ledger consistency check |
| `--on-violation` | `abort` is the default and the only permitted value for a real load; `report` exists for a dry-run survey only |

**Tool properties (contract):** deterministic (M4), resumable (M5), idempotent
(M12), never a dual-write (M8), never prints row contents (M11), and it must
**declare which rollback class it is in** (M9) at start (`--dry-run` prints the
class the real run would be in: Class 1 while the target has no new writes).

## 5. Canonical verification (beyond row counts)

Verification is a **separate, mandatory stage** (`--verify-only`) with its own
report. Row counts alone are **not** evidence and must never be the only check.

### 5.1 Structural

1. Table/view set equality: every expected destination exists, no unexpected
   application table exists.
2. Column-set, nullability and type equality against the mapping table in §2.
3. Constraint equality: PK, unique (with the §3.2 substitutions recorded), CHECK
   closed-enum lists, FK where kept.
4. Index equality for the retention/query-critical set (partitioned parent
   indexes present and inherited).
5. No `UNLOGGED` relation anywhere in the application schema
   (`pg_class.relpersistence='u'` must be empty); no `SECURITY DEFINER` function;
   trigger set matches `13` §4 exactly.

### 5.2 Canonical digest per table

For each table, compute a digest over rows ordered by the PK (or a declared
deterministic order) of a **canonical projection**:

- integers → canonical decimal (no `+`, no leading zeros, no float formatting);
- text ids/hashes → exact bytes, no collation transform;
- timestamps → canonical decimal epoch seconds;
- `BYTEA` → lowercase hex;
- JSONB projections → canonical JSON with sorted keys and no whitespace
  (note: this verifies the **projection**, never the signed payload);
- nullable → an explicit `NULL` marker byte, **distinct from** the empty string
  and from `0`.

Same canonical projection is computed on the SQLite source and the PG target; the
two digests must be equal. A mismatch reports the first divergent PK (never the
content).

### 5.3 Semantic equivalence checks

| # | Check | Failure means |
| --- | --- | --- |
| V1 | row count per table **and** PK set equality (not just totals) | lost or invented rows |
| V2 | FK/unique re-validation on the target (`pg_constraint` violations empty) | a constraint the source tolerated now fails, or a key was duplicated |
| V3 | timestamp equivalence: every epoch value exact, `NULL` stays `NULL`, no timezone shift | a `TIMESTAMPTZ` conversion leaked into a contract column |
| V4 | `NULL` vs `0` equivalence per nullable column (`COUNT(*) WHERE col IS NULL` equal on both sides) | a default/coercion changed "unknown" into "zero" |
| V5 | `BYTEA` byte equality and `body_sha256` recomputation match for every stored body | re-encoding or truncation |
| V6 | JSONB projection equality for `sources_json`, `expected_inbound_tags_json`, `details_json`, `result_json`, `counts_json`, `response_json` | projection drift (JSONB is not identity, but a changed projection changes behaviour) |
| V7 | numeric-bound round-trip: `MAX_NUMERIC` values present in the source survive exactly; no wrapped value exists on the target (`MAX_NUMERIC+1` absent) | signed conversion defect |
| V8 | closed-enum membership: every stored enum value is in the frozen vocabulary (no PG enum type drift) | an enum was widened |
| V9 | case-insensitive username uniqueness reproduced by the `lower(username)` index | NOCASE semantics lost |
| V10 | boolean conversion equality for `enabled`/`degraded` (0/1 ↔ false/true, no other values present in the source) | a non-0/1 value was silently coerced |

### 5.4 Security-state equivalence (mandatory, non-negotiable)

A migration that loses security state re-enables revoked nodes or purged data.
These checks are separate from V1–V10 and each must be reported explicitly.

| # | Check | Exact requirement |
| --- | --- | --- |
| S1 | **Revoked keys** | the set of `node_keys` with `state='revoked'` and their `revoked_at` is identical; no revoked key becomes active |
| S2 | **Revoked nodes** | the set of `nodes` with `state='revoked'`/`retired_at` non-null is identical |
| S3 | **Revoked enroll tokens** | `enroll_tokens.revoked_at` set and `used_at` set are identical; an unused+unrevoked token count matches exactly (an extra usable token is a security finding) |
| S4 | **Wipe / purge non-regression** | every `event_graveyard` row exists on the target; every `purge_tombstones` row exists with identical `purged_at`/`retain_until`/`counts_json`; **no** payload row exists for a graveyarded event on the target that did not exist on the source; a purged event cannot become re-creatable after migration |
| S5 | **High-water non-regression** | `node_boot.highest_gen`/`last_seq`/`boot_id` are identical per node; `boot_registry` rows are identical; **no** high-water decreases. A decrease is a fail-closed abort: it would allow replay of retired generations |
| S6 | **Dedupe non-regression** | `report_dedupe`, `nonce_dedupe`, `seq_dedupe` row counts and PK sets identical (a lost dedupe row permits a replay) |
| S7 | **Credential epoch** | `umc_users.auth_epoch` values identical; `umc_sessions.auth_epoch` identical; the mapping between them preserved so no session becomes valid again |
| S8 | **TOTP state** | `totp_secret` BYTEA identical (still encrypted), `totp_key_version` identical, `totp_last_counter` identical, `totp_locked_until`/`totp_failed_attempts` identical; `umc_totp_counters` set identical (a lost counter permits TOTP replay) |
| S9 | **Recovery codes** | every `(user_id, code_hash)` present with identical `used_at`; no code is un-used by the migration |
| S10 | **Sessions** | every session row preserved with `state`, `revoked_at`, `idle_expires_at`, `absolute_expires_at`, `csrf_hash`, `pending_secret` identical; **and** after cutover the invalidation policy of §7.2 is applied and recorded (preservation for audit, not for reuse) |
| S11 | **RBAC scopes** | `umc_user_event_scopes` set identical per user; `umc_users.role` identical; `enabled` identical. No scope is added |
| S12 | **Ledger consistency** | DB mirror max `seq`/`entry_hash` equals `--ledger-seq` and the ledger file's last checkpoint verifies against it; a mismatch aborts (exit 4) |
| S13 | **Alias/mapping history** | `aliases` and `route_mapping_versions`/`route_mapping_entries` sets identical, including `effective_from`; a dropped mapping version would silently re-attribute history |

### 5.5 What "verified" is not

A green `--verify-only` run is **not** a production acceptance. It proves the
conversion is faithful; it says nothing about capacity, latency, durability
under crash, backup/restore, security roles, or the frozen behavioural contract.
Those are separate gates (E2–E6).

## 6. Ledger and security state across the cutover

1. The ledger file (`security-ledger.jsonl`) + last signed checkpoint are
   **outside** the database and are **not** converted. The DB mirror becomes a
   query convenience only.
2. Before cutover the tool compares the mirror's last `(seq, entry_hash)` to the
   file's last record + checkpoint (S12). On mismatch: abort, no cutover.
3. After a restore, ledger replay + latestness + quarantine rules apply
   (`11` §15.4). A **valid but stale** ledger forces quarantine.
4. An in-DB-only ledger is forbidden as the authority: a PITR restore could
   otherwise rewind a revocation to a pre-revocation state.
5. The current implementation's `security_ledger` **table** is a known limitation
   relative to the frozen contract (file + signed checkpoints + fsync-before-
   commit). The PG work must not entrench the limitation: E3/E5 require the file
   to become authoritative, and the mirror to be non-authoritative.

## 7. Cutover and rollback classes

### 7.1 Cutover sequence (contract, not a runbook substitute)

1. Announce maintenance; stop the Center service (agents spool; business
   services unaffected).
2. Take a SQLite `VACUUM INTO` backup + SHA-256; take an *independent* copy of
   the ledger file + checkpoint; record both digests.
3. Run `--dry-run` on the stopped database copy; confirm digests and the
   rollback class.
4. Run the real migration into an empty target schema.
5. Run `--verify-only`; require all V* and S* checks green plus a matching
   canonical digest.
6. Apply the session-invalidation policy (§7.2) inside the same maintenance
   window; record it in the audit log and ledger.
7. Start the Center against PG with a startup assertion set (`11` §8) and the
   quarantine-free health check; keep ingest **disabled** until a first synthetic
   report + ACK-after-commit path is proven on the new backend.
8. Enable ingest; observe; record the cutover evidence bundle (repo-side
   references only — no secrets).
9. SQLite becomes an **immutable archive**: `chmod` read-only, retained per the
   backup policy, never opened by the service again.

### 7.2 Session invalidation policy (mandatory, both classes)

- **All** `umc_sessions` rows and `umc_preauth` rows are invalidated at cutover:
  `revoked_at` is stamped (rows preserved for audit) or the rows are dropped per
  the recorded policy, and `umc_users.auth_epoch` is incremented once per user.
- TOTP secrets/counters, recovery codes and RBAC scopes are **preserved, never
  reset** — invalidating them would be a security regression in the other
  direction (it would let an attacker use a stale factor after re-enrollment).
- The invalidation is audited (actor = migration tool/operator, action closed
  code) and mirrored into the ledger.
- Rationale: a backend cutover is a credential-state change of the environment;
  carrying live admin sessions across it would break the frozen session-binding
  rule (`03` §3 item 3, `06` SEC-35).

### 7.3 Rollback classes

| Class | Condition | Permitted action | Prohibited |
| --- | --- | --- | --- |
| **Class 1 — before any new write on PG** | no accepted report, no admin mutation, no session, no ledger record produced by the PG runtime | abort the cutover: stop the PG runtime, restore the service against the SQLite archive (read-write again), discard the PG target entirely. The ledger file is unchanged because no security mutation ran | Keeping the PG target as a "warm standby"; partially enabling ingest |
| **Class 2 — after new writes exist** | any report, session, admin action, retention run or security mutation has been durably written on PG | **No reverse migration and no automatic downgrade.** Either (a) fix forward on PG, or (b) restore SQLite from its pre-cutover backup **and** replay/reconcile the ledger (§6) with explicit Owner confirmation, accepting the loss of Class-2 data as a declared RPO event | Reversing the migration tool; pointing the service back at SQLite while PG has newer data and claiming no loss; "merging" the two stores |
| **Class 3 — failed verification** | §5 returns any mismatch | treat as **not migrated**: fix the tool/mapping, re-run from an empty target. The service stays on SQLite | Manually patching rows on the target to make verification green (that invalidates the evidence) |

The tool prints the class it would enter; the operator records it in the cutover
evidence. A Class-2 rollback is an **Owner-visible event**, not an ops detail.

## 8. Acceptance matrix E0–E7

Gate status vocabulary (exactly these four values):

- `IMPLEMENTED` — the code/configuration exists in a reviewed PR at the referenced
  HEAD, and no acceptance run has been performed.
- `VERIFIED-IN-ISOLATION` — the check ran and passed in an isolated environment
  (lab/CI/scratch cluster), bound to an exact commit + artifact digest.
- `OWNER-DECISION-REQUIRED` — cannot proceed without a recorded Owner decision.
- `NOT-RUN` — nothing exists yet.

| Gate | Requirement | Evidence type | Gate status |
| --- | --- | --- | --- |
| **E0.1** | The 2026-11-29 Owner directive is recorded with its exact scope | recorded decision register ([12](12-postgresql-owner-decisions.md)), reviewed and merged | `NOT-RUN` (register drafted here; not merged, not reviewed) |
| **E0.2** | Frozen files are byte-identical to the baseline (`04*`, `contracts/**`, `um-lt-*`): SHA-256 manifest at the exact final HEAD | SHA-256 manifest + `git diff --stat` showing zero changes under the frozen paths | `NOT-RUN` |
| **E0.3** | No wire/contract/retention/quota/UM-LT/UM-D change is bundled into the PG work | review record + diff scope declaration per PR | `NOT-RUN` |
| **E0.4** | The superseded statements are enumerated with file+line cites and the "Center database only" boundary is explicit | `11` §4 accepted by independent review | `NOT-RUN` |
| **E1.1** | `um-pg-migrate` exists, offline, read-only on source, dry-run-first, resumable, deterministic (M1–M6, M12) | source review + a dry-run report from a synthetic v17 database | `NOT-RUN` |
| **E1.2** | Full v17 → PG conversion of a synthetic database with **all 41 tables + 1 view** populated | migration report (counts, digests, tool version, source digest) | `NOT-RUN` |
| **E1.3** | Canonical verification V1–V10 green | `--verify-only` report + per-table digest equality | `NOT-RUN` |
| **E1.4** | Security-state equivalence S1–S13 green, including a revoked-node/revoked-key/purged-event/failed-TOTP fixture | `--verify-only` security section + fixture description | `NOT-RUN` |
| **E1.5** | Determinism proof: two runs from the same source produce identical digests | two reports compared | `NOT-RUN` |
| **E1.6** | Resume proof: interrupt mid-run, `--resume` completes, verification still green, no duplicate rows | interruption log + final verification | `NOT-RUN` |
| **E1.7** | A violating fixture (non-canonical seq, out-of-range number, wrapped value, 0/3 boolean) aborts with the correct exit code and no partial target | negative fixture results | `NOT-RUN` |
| **E1.8** | Dry-run writes nothing durable (target schema unchanged after a dry run) | before/after catalog comparison | `NOT-RUN` |
| **E2.1** | Frozen positive signed vectors verify against the PG-backed runtime; negative crypto vectors fail | conformance harness output referencing `contracts/v1/test-vectors.v1.json` | `NOT-RUN` |
| **E2.2** | All 67 behavioural negative cases (`negative-vectors.v1.json`) + REC-01..REC-30 + rev-6 AMEND-REC-27-A..F + rev-7 gates execute on PG | harness output per case | `NOT-RUN` |
| **E2.3** | Dedupe/high-water/identity enforced globally and **not** weakened by partitioning: a duplicate report across two partitions is rejected | targeted test + constraint inventory | `NOT-RUN` |
| **E2.4** | `SELECT FOR UPDATE`/CAS/advisory-lock serialization proven under a concurrent harness (2+ writers, same node, same event) | concurrency harness output (no lost update, no double accept) | `NOT-RUN` |
| **E2.5** | Immutability of route mappings: UPDATE/DELETE rejected outside a purge, allowed inside `mapping\|finalizing`, `TRUNCATE` denied | negative test output | `NOT-RUN` |
| **E2.6** | `40001`/`40P01` bounded retry does **not** bypass high-water; a forced serialization failure replays full validation | fault-injection log | `NOT-RUN` |
| **E2.7** | Ambiguous commit resolves to `duplicate`/`accepted`/`503` correctly and never double-writes | fault-injection log | `NOT-RUN` |
| **E2.8** | Retention/purge state machines are durable and resumable on PG (crash mid-purge, resume, no orphan rows) | crash/resume transcript + row counts | `NOT-RUN` |
| **E2.9** | Partition drop guard: a forbidden drop (archive-protected or unexpired row) is refused; an allowed drop is audited | negative + positive drop tests | `NOT-RUN` |
| **E2.10** | No `UNLOGGED` relation, no `SECURITY DEFINER` function, trigger set matches `13` §4 | catalog assertions | `NOT-RUN` |
| **E3.1** | Startup assertions enforce `synchronous_commit=on`, `fsync=on`, `full_page_writes=on`, `wal_level>=replica`; a non-conforming cluster **fails to start** | startup-refusal test output | `NOT-RUN` |
| **E3.2** | Kill -9 during ingest: no ACK without commit; committed reports survive; retry gets `duplicate` | crash-loop transcript + DB state after each kill | `NOT-RUN` |
| **E3.3** | Power-loss-class test (lab/VM) preserves accepted ACKs | harness transcript (lab scope stated honestly) | `NOT-RUN` |
| **E3.4** | Timeout settings present and effective (`statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`) | `pg_settings`/role config dump + a blocked-lock test | `NOT-RUN` |
| **E3.5** | WAL archive failure blocks recycling and alarms (fail-closed) | induced archive failure transcript | `NOT-RUN` |
| **E4.1** | Ingest p95 including durable commit `<150 ms`, durable report transaction p95 `<50 ms` at the planning load | load report | `NOT-RUN` (`UNMEASURED`) |
| **E4.2** | 200-node steady state CPU/RSS targets (`06` §7.1 L188–199) on the PG-backed center | load report | `NOT-RUN` (`UNMEASURED`) |
| **E4.3** | 500-node stress: passes, or a reported miss that forces a Q-SIZE/Q-HOST decision (never a relaxed gate) | stress report | `NOT-RUN` (`UNMEASURED`) |
| **E4.4** | 30-day accelerated cycle: cluster size vs the **5 GiB active / 10 GiB overlap** payload basis, WAL volume, bloat, autovacuum I/O | capacity report with measurement method | `NOT-RUN` (`UNMEASURED`) |
| **E4.5** | Retention batch `≤50 000 rows/txn` does not breach ingest p95; purge and dashboard load run concurrently without starvation | load report per scenario | `NOT-RUN` (`UNMEASURED`) |
| **E4.6** | Disk-pressure degradation order observed at 70/80/90/95 % with no durability setting changed | accelerated fill transcript | `NOT-RUN` |
| **E4.7** | Backup window (`<10 min`) and size budget measured on a 30-day dataset | backup report | `NOT-RUN` (`UNMEASURED`) |
| **E5.1** | Nightly base backup + WAL archiving + `pg_verifybackup` succeeds; manifest records ledger `(seq, record_hash)` | backup artifacts + verification output | `NOT-RUN` |
| **E5.2** | Restore drill: restore to scratch, verify, measure RTO | restore transcript with timings | `NOT-RUN` (`UNMEASURED`) |
| **E5.3** | PITR to a stated boundary works and the achieved recovery point is reported honestly (no "any second" claim) | PITR transcript + stated recovery point | `NOT-RUN` |
| **E5.4** | Ledger + signed checkpoint verify independently of the database; the ledger is outside every restore | verification output + path/ownership proof | `NOT-RUN` |
| **E5.5** | **Valid-but-stale ledger forces quarantine**: ingest stays disabled, no node permissions restored, and only an Owner decision lifts it | quarantine drill transcript | `NOT-RUN` |
| **E5.6** | Restore of a backup predating a purge stays blocked without explicit Owner confirmation; `event_graveyard` restored correctly | drill transcript | `NOT-RUN` |
| **E5.7** | Post-restore ledger replay re-applies revocations/purges before ingest is enabled | replay transcript | `NOT-RUN` |
| **E6.1** | Role matrix proven: `umc_runtime` cannot DDL/TRUNCATE/read backups/read the ledger file; `umc_migrator` cannot serve traffic; `umc_backup` cannot DML | grant-matrix test output | `NOT-RUN` |
| **E6.2** | `pg_hba.conf` dumped and diffed to the reviewed policy; no `trust`/`md5` for the app role; SCRAM verified | config dump + auth test | `NOT-RUN` |
| **E6.3** | No public PG listener: `listen_addresses` loopback only, no firewall opening, no tunnel hostname, no container port | config + network probe | `NOT-RUN` |
| **E6.4** | Secret scan: no password/DSN/master key/TOTP secret/session token in binaries, logs, `pg_stat_activity` statements, backups, frontend bundle, URLs, or Git | scan report | `NOT-RUN` |
| **E6.5** | SEC-16/SEC-19/SEC-20 re-expressed as PG tests and passing honestly (no improvement claim) | security test report | `NOT-RUN` |
| **E6.6** | Session invalidation at cutover executed and audited; TOTP/recovery/RBAC preserved (no reset) | cutover evidence | `NOT-RUN` |
| **E7.1** | Independent review PASS on the PG contract + implementation at the exact final HEAD | review record | `NOT-RUN` |
| **E7.2** | Exact-HEAD CI green (build/vet/test/race/contract lanes), no weakened or skipped test | CI run reference bound to the commit | `NOT-RUN` |
| **E7.3** | Owner merge authorization for the amendment PR (normal Merge Commit, no squash/rebase/force) | Owner record | `OWNER-DECISION-REQUIRED` |
| **E7.4** | Separate production authorization: cutover on a real host, credentials, DNS/tunnel, deployment | Owner record | `OWNER-DECISION-REQUIRED` (production is HOLD) |
| **E7.5** | Rollback class declared and rehearsed for the exact cutover plan; Class-1 abort proven possible | rehearsal transcript | `NOT-RUN` |

## 9. The no-PASS rule

> **No gate may be marked PASS without bound evidence at the exact final HEAD.**

Binding consequences:

1. **Bound** means: evidence names a commit SHA, an artifact digest (binary or
   schema file SHA-256), the environment, the tool version, the exact command,
   and the raw output — all of which the reviewer can re-run.
2. **Exact final HEAD** means the commit the PR is merged at (and after a rebase,
   the *new* HEAD). Evidence from an earlier SHA is `VERIFIED-IN-ISOLATION`
   (useful), never `PASS`.
3. A green local run, a plan, a checklist, a comment, a "should work" argument, a
   JSON parser accepting a fixture, or a row-count match are **not** evidence.
4. A miss is **reported, not averaged away** (`06` §7.4). A gate that misses its
   target stays `VERIFIED-IN-ISOLATION` with the miss documented, and the
   consequences (Q-SIZE/Q-HOST decision, or a failing gate) are recorded.
5. Any gate that would require relaxing a frozen contract to pass is
   `OWNER-DECISION-REQUIRED`, never silently waived.
6. `docs/um/um-127/09-power-loss-generation-amendment-draft.md` and the unmerged
   PostgreSQL scratch artifacts in other worktrees (e.g. a generated
   `schema_postgres.sql` draft) are **not evidence** and must not be cited as
   such.

## 10. Open questions this document deliberately leaves open

| # | Question | Owner/phase |
| --- | --- | --- |
| O1 | Exact partition granularity (`monthly` assumed) and pre-creation horizon | E1/E2 (reviewed migration), no Owner decision needed for the mechanism |
| O2 | Whether `snapshots`/`report_metrics` keep a payload column at all in PG or move to a derived projection | E1 + owner review of any storage-semantics change; retention must not change |
| O3 | `--tables` staged-load policy across multiple maintenance windows | E7 cutover plan |
| O4 | WAL/backup size terms inside the 40 GB budget | E4/E5 → Q-SIZE |
| O5 | Off-host ledger custody and off-host backup destination | Owner (Q-LEDGER, Q-BACKUP) |
| O6 | Retention policy A vs B in the PG partitioning guard | Owner (Q-RET) |
| O7 | ADR identifier collision (`ADR-UM-005` used twice) | next authorized contract amendment |
| O8 | Whether the SQLite storage code is deleted in the same PR as the cutover or later | E7 cutover plan; deletion is evidence-gated (`11` §19.4) |
