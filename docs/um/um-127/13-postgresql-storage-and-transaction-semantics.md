# UM-127 13 — PostgreSQL storage and transaction semantics contract

- Status: **PROPOSED contract for the PostgreSQL Center runtime**, authorized by
  the 2026-11-29 Owner directive ([12](12-postgresql-owner-decisions.md)),
  architected in [11](11-postgresql-architecture-adr.md). Not implementation, not
  deployment. Every statement here is a requirement to be evidenced at E1–E6
  ([14](14-postgresql-migration-and-acceptance-matrix.md) §8).
- Binding baseline: `main` `52939169`; frozen wire contracts rev-5/rev-6/rev-7
  unchanged. This document does **not** change any wire value, header, signing
  string, enum, cap, error code, retention number or quota.
- Source of the table inventory referenced here: implementation schema
  `um/internal/store/schema.go` (`SchemaVersion = 17`, L46; migrations
  L84–939) as the **migration source**, and the revised PG mapping in `14` §3.
  Where this document names a table, the authoritative column list is `14` §3
  plus that file; nothing here invents a column.
- **Rule for unmeasured values:** written `UNMEASURED — requires E1/E4 evidence`.

## 1. Design principles

1. **The wire is the contract; storage is a projection.** Every stored value has
   a defined conversion from the canonical wire form (`04`, `contracts/v1/**`)
   and back. A storage type that cannot round-trip a wire value is a defect.
2. **Durability and identity are enforced by the database**, not by Go code
   discipline. If a rule can be a constraint or a lock, it must be.
3. **No in-memory-only durable state.** Boot high-water, dedupe, sessions,
   counters and the ledger mirror all survive a process kill and a connection
   loss.
4. **Partitioning is a physical optimization only.** It may never be the sole
   enforcer of identity or uniqueness (`11` §12).
5. **Fail closed on unknown state.** An unreachable database, an unverifiable
   migration version, a missing future partition or an ambiguous commit yields a
   closed error code and no ACK — never a guess.

## 2. Type mapping rules

### 2.1 Protocol integers → `BIGINT`

| Rule | Statement |
| --- | --- |
| T1 | Every field the frozen contract calls a protocol number (`boot_gen`, `seq`, `highest_gen`, `last_seq`, `boot_registry.boot_gen/last_seq`, `effective_from`, `version`, `collected_at`, `received_at`, `sent_at`, `observed_at`, `event_at`, `bucket_start`, `cadence_seconds`, `config_version`, counts, byte counters, connection counts) is stored as **`BIGINT`** (signed 64-bit). |
| T2 | `boot_gen`, `seq`, `highest_gen`, `last_seq` carry a CHECK in the contract's exact bounds range (`1 … 9223372036854775806`), mirroring the frozen rule. Internal "unset" is `NULL`, **never** `0` (see §2.4). |
| T3 | **Forbidden column types for protocol numbers**: `TEXT`, `VARCHAR`, `NUMERIC`/`DECIMAL`, `REAL`/`DOUBLE PRECISION`, `MONEY`, `SMALLINT`/`INTEGER` (insufficient range), and any unsigned emulation via `NUMERIC`. A `TEXT` round-trip of a numeric is a defect even if it "works". |
| T4 | Conversion happens **after** canonical-decimal validation and range check (frozen order: parse → range check → signed conversion). The PG layer must not receive a pre-converted value from an unvalidated path; the ingest handler validates, then the repository converts with an explicit overflow-free helper. |
| T5 | `REAL`/`DOUBLE PRECISION` is permitted **only** where the contract itself is a float: `rate_window_seconds`, `uplink/downlink_observed_rate_bps`. They must never be used for a counter, byte total or identity. **Scope note:** these are rev-7 *observation* rate fields, which `um-lt-data-semantics.md` defines as producer-reported floating rates; they are outside the scope of `04` §13 item 4 ("protocol numeric state is never REAL"), which governs the rev-5/6 protocol counters. That rule is therefore **not** weakened here — the two field families are distinct and are stored in different columns. |
| T6 | Identity/hash/id fields (`node_id`, `event_id`, `report_id`, `key_id`, `nonce`, `token_hash`, `session_id_hash`, `body_sha256`, `fingerprint`, `source_epoch`, `event_id_json`) stay **`TEXT`** unless a specific rule below says otherwise. They are canonical-form strings from the wire, **not** UUID types, and must not be coerced to `uuid`/`bytea` (that would create a second canonical form and a conversion surface). Validation of their canonical form is the handler's job. |

### 2.2 Timestamp policy: `BIGINT` epoch seconds is canonical

**Decision (normative):**

- **The Center keeps `BIGINT` epoch seconds (UTC) as the canonical, wire-
  compatible representation for every contract timestamp.** All columns in §2.1
  that are timestamps stay `BIGINT`.
- **`TIMESTAMPTZ` is allowed only for operator-facing / internal metadata that
  is not part of any wire field, dedupe key, retention boundary, ordering
  decision or ACK value**, e.g. an operator runbook note, a maintenance-log
  row, `pg_schema_migrations.applied_at` (implementation draft uses `BIGINT`
  there as well; either is acceptable **only** because no contract depends on
  it). Any such use is recorded in the schema review notes.
- **Rationale:** epoch seconds are the frozen wire unit; converting to
  `TIMESTAMPTZ` introduces session `TimeZone`/`DateStyle`/`IntervalStyle`
  dependence, precision ambiguity (fractional seconds) and a second
  representation for the same value. Retention cutoffs, `stale_after`, the
  `±300 s` freshness window, `collected_at ≤ sent_at + 60 s`, the archive tail
  `T + 30 d` and every bucket boundary are integer arithmetic against the frozen
  contract; they must not depend on a server-side timezone.
- **Hard rules for PG timestamps:**
  1. `SET TIME ZONE 'UTC'` for every application role/pool (connection init) even
     though no contract column uses `timestamptz` — this removes a class of
     accidental behaviour change if a future column adopts it.
  2. `now()`/`clock_timestamp()`/`CURRENT_TIMESTAMP` must **never** substitute
     for the Center's injected clock when writing a contract timestamp. The
     Center passes `now` explicitly (as the existing store API does, e.g.
     `CreateEnrollToken(..., expiresAt, now)`), so tests remain deterministic.
  3. A `DEFAULT now()` on any contract timestamp column is a review defect: it
     makes writes non-deterministic and breaks the migration tool's
     determinism requirement (`11` §14 M4).
  4. `EXTRACT(EPOCH FROM …)`-style conversion is forbidden in contract paths;
     values are integers end to end.

### 2.3 Signed payload bytes → `BYTEA`

| Rule | Statement |
| --- | --- |
| B1 | The **exact decoded request body bytes** referenced by a signature/body hash are stored as `BYTEA` (`payload_json` in `snapshots`, `report_metrics`, `report_event_reports`, `archive_records`-era tables). |
| B2 | `BYTEA` content is **byte-exact**: no re-encoding, no JSON re-serialization, no trimming, no normalized line endings. A verify-at-rest digest (`body_sha256`) is recomputed from the `BYTEA` and compared; a mismatch is corruption, not a warning. |
| B3 | `BYTEA` is never used for a protocol integer or a canonical id. The frozen contract's "no TEXT/BLOB for numbers" rule maps to "no BYTEA for numbers". |
| B4 | A body may additionally be **projected** into typed/JSONB columns, but the `BYTEA` copy remains the authoritative signed bytes (see §2.5). |
| B5 | Encrypted-at-rest values (TOTP secret envelopes, pending TOTP secrets) are `BYTEA` with a key-version column; the master key is external (`11` §10.3). |

### 2.4 `NULL` vs zero (frozen, re-expressed)

1. **`NULL` means "unknown / not applicable / unset". `0` means "measured zero".**
   The frozen rule (`04` §13 L989–990: "Internal rows that only carry an 'unset'
   state use `NULL`, not `0`"; `contracts/v1/README.md` L76–77: "Missing metrics
   are `null`, not `0`") is **unchanged and enforced at the storage layer**.
2. Any column where "unset" is possible must be nullable. Defaulting such a
   column to `0` is a **contract violation**, not a style choice.
3. `NOT NULL` is correct where the wire guarantees presence (e.g. `collected_at`,
   `received_at`, `report_id`, `node_id`, `event_id`, `node_class`).
4. A CHECK may not "repair" a semantic violation by mapping `NULL`→`0`; the
   handler must reject the input (`invalid_request`) instead.
5. Availability/quality columns are closed-enum `TEXT`
   (`ok|partial|unavailable`, `lower_bound|partial|unavailable`,
   `fresh|stale|unavailable`) and must never be `BOOLEAN`: "unavailable" is not
   "false", and the UI honesty rule (`06` §5 inv. 8, SEC-33) depends on this.

### 2.5 `JSONB`: projections only, never identity

| Rule | Statement |
| --- | --- |
| J1 | `JSONB` may store **derived, non-authoritative projections**: `sources_json`, `expected_inbound_tags_json`, `details_json` (closed per-kind details), `response_json` of a rotation, `counts_json` of a tombstone, `result_json` of a retention run, `meta_value` envelopes. |
| J2 | **`JSONB` must never be the authoritative carrier of the signed-payload identity.** `report_id`, nonce, `seq`, `boot_gen`, `body_sha256`, `source_epoch`, timestamp and numeric fields are never read out of a JSONB document to make an accept/dedupe/high-water/retention decision. Those decisions read typed columns only. |
| J3 | The canonical signed bytes stay in `BYTEA` (§2.3). A JSONB projection must be **reconstructible** from the `BYTEA` and must never be treated as the source for signature verification, digest comparison or re-signing. |
| J4 | `JSONB` normalization (key order, whitespace, duplicate-key collapse, numeric coercion) means `JSONB` **cannot** reproduce canonical signed bytes. Any test that compares `JSONB::text` to a signed body is invalid and must be rejected in review. |
| J5 | JSONB payload size stays inside the frozen caps (`≤2 KiB` per-event detail map per `02` ADR-UM-008 L204–205; `≤128 KiB` decoded / `≤8 KiB` enroll per `contracts/v1/README.md` L88–89). A JSONB value exceeding its bounded schema is a validation failure, not a storage decision. |
| J6 | JSON parsed from the wire is validated by the closed schema **before** insertion; `jsonb` acceptance is not validation. `jsonb` with a duplicate key is accepted silently by PG, which is exactly why schema validation must happen first. |
| J7 | Optional extension `jsonb_path_ops` GIN indexes are permitted only on bounded, query-projected keys, never on an unbounded detail map. |

### 2.6 Boolean, enum and flag columns

- `BOOLEAN` is used only for genuinely boolean state (`enabled`, `degraded`).
  The SQLite `0/1` INTEGER flags convert to `BOOLEAN` with an explicit
  equivalence check at migration (`14` §5.2).
- Closed enums are `TEXT` + CHECK (not PG `ENUM` types): a PG enum type requires
  `ALTER TYPE` for every addition, which is a schema-lock and migration-ordering
  hazard, and it makes the fail-closed newer-schema rule harder. The CHECK list
  must be identical to the frozen closed vocabulary.
- File-mode/size semantics: no column stores a permission bitmask.

### 2.7 Collation and ordering

- Cluster `LC_COLLATE` is byte-wise **`C` only** (`C.UTF-8` is rejected: glibc full
  Unicode folding is not equivalent to SQLite `COLLATE NOCASE`, see `11` §6.2.4) so `ORDER BY` on ids/hashes
  and the `lower(username)` unique index are deterministic and portable
  (`11` §6.2.4).
- Admin usernames are case-insensitive-unique via
  `CREATE UNIQUE INDEX … ON umc_users (lower(username))`; this replaces SQLite's
  `COLLATE NOCASE` with an explicit, inspectable index. The equivalence must be
  verified at E1 (a NOCASE-colliding pair must fail on PG too).

## 3. Immutable history tables

| Table | Immutability requirement | Enforcement |
| --- | --- | --- |
| `route_mapping_versions` | append-only; a change is a **new version** with a later `effective_from`; never rewritten or deleted before event purge (`05` §2 L48, `03` §9 L229) | triggers (§4) + unique `(event_id, windows_node_id, version)` + unique `(event_id, windows_node_id, effective_from)` |
| `route_mapping_entries` | append-only rows belonging to an immutable version | triggers (§4) + PK `(event_id, windows_node_id, version, route_token)` + FK `target_node_id → nodes` |
| `node_config_history` | effective-dated append-only config facts; reports are validated against the config effective at `collected_at` | no UPDATE path in code; unique `(node_id, config_version)`; correction = new `config_version` |
| `snapshots`, `report_metrics`, `report_event_reports`, `traffic_observation_reports`, `traffic_observations`, `traffic_observation_buckets` | stored history is never edited in place; the only mutations are retention/purge **deletes** | no UPDATE statement exists in the data path, so a DB-level UPDATE trigger on these tables is optional (§4.1 covers the triggers that ARE mandatory: the append-only route-mapping pair); retention must still be able to DELETE |
| `admin_audit`, `security_ledger` (mirror), `purge_tombstones`, `event_graveyard`, `retention_runs` | append-only audit/forensic records | inserts only; no DELETE except the class retention rule for `admin_audit`; `event_graveyard` is **permanent** |
| `key_rotations` | state machine rows transition forward (`awaiting_proof→confirmed\|aborted`); history is not rewritten | transitions are CAS `UPDATE … WHERE state = <expected>`; no delete before key identity retention |

Rule: an "immutable" claim requires either a trigger, a missing grant, or both.
A comment saying "append-only" is not enforcement, and E2 must attempt the
forbidden mutation and prove it fails.

## 4. Trigger and enforcement strategy (append-only route mappings)

### 4.1 Required triggers

The SQLite implementation uses `BEFORE UPDATE`/`BEFORE DELETE` triggers that
`RAISE(ABORT)` (`um/internal/store/schema.go` L323–333 for the `_no_update`
variants; v6 L520–529 for the delete variants). The PG equivalent:

```sql
CREATE OR REPLACE FUNCTION umc_reject_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'immutable relation %: % is forbidden', TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'restrict_violation';
END $$;

CREATE TRIGGER route_mapping_versions_no_update
  BEFORE UPDATE ON route_mapping_versions
  FOR EACH ROW EXECUTE FUNCTION umc_reject_mutation();

CREATE TRIGGER route_mapping_entries_no_update
  BEFORE UPDATE ON route_mapping_entries
  FOR EACH ROW EXECUTE FUNCTION umc_reject_mutation();
```

### 4.2 The purge exception (must be preserved exactly)

The SQLite v6 design permits deletion **only** inside an authorized purge, gated
by `purge_ops` state `mapping|finalizing` (`schema.go` L522–529). The PG trigger
must reproduce it:

```sql
-- PostgreSQL does NOT allow a subquery in a trigger WHEN expression
-- (CREATE TRIGGER reference: "Currently, WHEN expressions cannot contain
-- subqueries"), so the purge_ops lookup lives in the function body, not in WHEN.
CREATE OR REPLACE FUNCTION umc_reject_immutable_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, umc AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM purge_ops p
              WHERE p.event_id = OLD.event_id
                AND p.state IN ('mapping','finalizing')) THEN
    RETURN OLD;                     -- authorized purge: allow the delete
  END IF;
  RAISE EXCEPTION '% rows are immutable', TG_TABLE_NAME
        USING ERRCODE = 'restrict_violation';   -- SQLSTATE 23001
END;
$$;

CREATE TRIGGER route_mapping_entries_no_delete
  BEFORE DELETE ON route_mapping_entries
  FOR EACH ROW EXECUTE FUNCTION umc_reject_immutable_delete();
```

The UPDATE-rejection trigger is unconditional and can stay declarative
(`BEFORE UPDATE ... EXECUTE FUNCTION umc_reject_mutation()`).

The same shape applies to `route_mapping_versions`. **Do not** replace this with
a role grant alone: the purge runs as `umc_runtime`, so a grant cannot express
"delete only during an authorized purge". **Do not** replace it with
`TRUNCATE`-based cleanup: `TRUNCATE` bypasses row triggers and would be an
unlogged, unaudited mass delete of history → forbidden on immutable tables.

### 4.3 Definer/security and search_path

- Trigger functions are created by `umc_migrator` with an explicit
  `SET search_path = pg_catalog, umc` (pinned) and **`SECURITY INVOKER`** (default).
  Do **not** use `SECURITY DEFINER` here: it would give `umc_runtime` an
  escalation path if the function body ever grew. The function performs no
  privileged read.
- The `purge_ops` lookup inside the trigger runs as the invoking runtime role,
  which has `SELECT` on `purge_ops`; if a future change removes that grant, the
  trigger fails closed (delete rejected) — the desired direction.

### 4.4 Additional enforcement layers (defense in depth)

1. **Grants**: `umc_runtime` has no `TRUNCATE` anywhere; `DELETE` only on the
   retention/purge target set; **no** `DELETE` on `route_mapping_*`,
   `event_graveyard`, `purge_tombstones`, `security_ledger` (mirror),
   `retention_runs`.
2. **No `ON DELETE CASCADE` on immutable parents.** A cascade is an unaudited
   delete path; where SQLite used row-level FK without cascade, PG keeps
   `NO ACTION` and the purge performs explicit, audited, ordered deletes.
   (`traffic_observations` → `traffic_observation_reports` may keep a cascade
   **only** if the parent delete is itself the audited retention path and the
   child is pure derived data; this must be recorded in the schema review, not
   assumed.)
3. **Row-level `FOR UPDATE` on `purge_ops`** serializes the purge state machine
   (§7.3) instead of the SQLite in-process map mutex.
4. **Audit of the enforcement itself**: E2 must (a) attempt `UPDATE` on a mapping
   version → expect `restrict_violation`; (b) attempt `DELETE` outside a purge →
   expect rejection; (c) attempt `DELETE` inside `mapping` state → expect success;
   (d) attempt `TRUNCATE` → expect permission error.

## 5. Transaction boundaries (exact list)

Every boundary below is a **single PG transaction**. A boundary may not be split
into "write then confirm later"; if a step fails, the whole boundary rolls back
and the caller gets a closed error with **no** ACK.

### 5.1 T-INGEST — one accepted report

Participants (all-or-nothing, mirroring `04` §13 L991–994):

1. `SELECT … FOR UPDATE` the `node_boot` row for `node_id` (row lock; created in
   the same transaction if absent via `INSERT … ON CONFLICT DO NOTHING` then
   re-select, to avoid a lost-update race on first contact).
2. Validate the attempt in Go against the locked high-water + `seq_dedupe`
   history (`protocol.Evaluate` equivalent) — **inside** the transaction so the
   decision cannot be invalidated by a concurrent writer.
3. `INSERT INTO report_dedupe … ON CONFLICT (node_id, report_id) DO NOTHING`; if
   no row was inserted, classify `duplicate`/`report_conflict` by comparing
   `body_sha256`. A duplicate suppresses the **payload** write only — it does
   **not** suppress the transport high-water update (see step 6): the frozen
   rule (`04` §6.2 L327–332, rev-6 `AMEND-REC-27-B`) requires that when the
   **first report of a new generation is a duplicate**, `highest_gen`, `boot_id`,
   `last_seq`, `last_fingerprint` and the `boot_registry` row are still committed
   in the same transaction while no data row is written. Skipping step 6 here
   would leave the high-water stale and break the rev-5 A-1 / rev-6 power-loss
   contract. A `report_conflict` (same id, different `body_sha256`) is
   `409 report_conflict` and commits nothing.
4. `INSERT INTO nonce_dedupe` (unique `(node_id, nonce)`); a conflict is
   **`409 nonce_reuse`** per the frozen vocabulary (`04` L272–278, L388: a
   reused nonce is permanent and a security event). An identical fingerprint is
   an exact retry and proceeds; a differing fingerprint is `nonce_reuse`. It is
   **not** `sequence_conflict`, and `nonce_reuse` takes priority over a boot
   conflict (`TestB2NonceReuseHasPriorityOverBootConflict`).
5. `INSERT INTO seq_dedupe` (unique `(node_id, boot_gen, boot_id, seq)`).
6. `UPDATE node_boot` to the new high-water + `INSERT/UPDATE boot_registry`
   (`state='active'`). This step runs for **both** `accepted` and `duplicate`
   outcomes; only a rejected/conflicting request skips it.
7. Payload writes (accepted only): `snapshots` (+ `node_latest` upsert when the
   snapshot is newer by `collected_at`), or `report_metrics`, or
   `report_event_reports` + `report_events`, or the traffic tables.
8. `UPDATE nodes SET last_seen_at` when the attempt was accepted.
9. `COMMIT`. **Only then** may the ACK be emitted (U6).

**Explicitly excluded from T-INGEST:** ledger file append (separate, ordered
before DB commit for security mutations — §5.4), audit-log write for
non-security ingest, and any web/session work.

### 5.2 T-ENROLL — enrollment (active on commit)

**Lock-order exception (recorded).** T-ENROLL is the one path that locks
`enroll_tokens` (order class 4) **before** the new `nodes` row (class 2). This is
safe because the `nodes` row it inserts is brand new — no other transaction can
hold a lock on a not-yet-existing `node_id`, so no lock cycle is possible with the
documented order. The exception is recorded here rather than silently violating
§6's stated ordering, and it is the only such exception; any new path that locks
a pre-existing `nodes` row after `enroll_tokens` must be rejected in review.

One transaction: `SELECT … FOR UPDATE` the `enroll_tokens` row by `token_hash`
(validates unused/unexpired/class scope) → insert `nodes` (with `node_class`
bound from token scope, immutable) → insert `node_keys` (public key, active) →
insert `node_configs` + `node_config_history` version 1 (fail-closed defaults,
`effective_from = registration time`) → mark token `used_at` → `COMMIT`. Active
only after commit; a lost response leaves a normal active orphan for admin
revocation (frozen `03` §10 L266–269, SEC-37). No `pending_activation` state is
introduced.

### 5.3 T-ROTATE — rotation proof and state transitions

- `SELECT … FOR UPDATE` `key_rotations` by `(node_id, nonce)`; verify persisted
  body hash, expiry and state; full boot/seq/nonce/identity validation before
  any replay decision; new key activation + old key `revoked_at` happen in **one**
  transaction **only** on new-key proof. Expiry aborts only the provisional new
  key (`awaiting_proof→aborted`), never the old key. Every transition is CAS:
  `UPDATE key_rotations SET state='confirmed' WHERE node_id=$1 AND nonce=$2 AND state='awaiting_proof'`
  — zero rows affected means the state moved (report a closed conflict, do not
  force).

### 5.4 T-SECURITY-MUTATION — revoke / purge / archive / credential change

Ordering (frozen `05` §6.3 L225–232, retained): **append + fsync the ledger file
first, then commit the DB transaction, then respond to the admin.** If the
process dies between ledger fsync and DB commit, the operation is retried
idempotently from the persisted ledger `seq` (append idempotent by
`(seq, record_hash)`); the DB mirror insert uses
`ON CONFLICT (seq) DO NOTHING`.

### 5.5 T-PURGE — durable purge operation

Modeled on the existing durable state machine (`purge_ops` states
`purging→mapping→finalizing→completed`, `schema.go` L501–512, plus the partial
unique index enforcing **one** incomplete op per event, v8 L565–566):

- Each phase is its own transaction with a durable `purge_ops` row updated in the
  same transaction as the phase's deletions (deleted-row counters advance
  monotonically). A crash resumes from the persisted `state`/`phase`.
- Mapping deletion is permitted **only** while `state ∈ {mapping, finalizing}`
  (trigger exception §4.2).
- `completed` + `event_graveyard` + `purge_tombstones` (180 d, content-free) +
  audit record + ledger record are the terminal facts; the catalog row survives its data
  **until purge** (`05` §1 L29–33, §3 L65–69); nothing ties it to the 180 d
  tombstone lifetime.
- Serialization: `pg_advisory_xact_lock(hashtextextended(event_id, 0))` **and**
  `SELECT … FOR UPDATE` on the `purge_ops` row. The advisory lock is
  transaction-scoped so a crash cannot strand it.

### 5.6 T-RETENTION — one bounded deletion batch

`≤50 000 rows` per transaction (unchanged, `05` §3 rule 1), oldest-first per
class, resumable and idempotent. Each batch updates `retention_runs` /
`retention_state` in the **same** transaction as its deletions so a crash cannot
report progress it did not make. Failure is soft and visible (degraded flag,
failure counter), never a crash and never a silent skip.

### 5.7 T-AUTH — admin authentication and session mutations

Password/TOTP verification work that is expensive (**Argon2id**, TOTP window
evaluation) must happen **outside** the transaction; the transaction then applies
the result with a CAS on `auth_epoch` (existing pattern
`um/internal/store/umc_auth.go` L379/L432/L469). Never hold a transaction open
across Argon2id — that is the exact defect the SQLite design avoided, and on PG it
would burn a pool slot plus WAL.

### 5.8 T-ADMIN-WRITE — event create/rename, alias, mapping version, enroll token

One transaction each, with the mapping version append using
`pg_advisory_xact_lock(hashtextextended(event_id || ':' || windows_node_id, 1))` to serialize
"next version = max+1" and `effective_from` monotonicity, then re-reading the
latest version inside the lock and re-validating. A backdated or equal
`effective_from` is rejected (history is never re-attributed).

### 5.9 T-MAINT — partition maintenance / offline maintenance

Partition create/drop and `VACUUM FULL` are **not** application transactions;
they run under `umc_migrator`/an operator session with an advisory lock so the app
cannot race a detach, and with an explicit dry-run report (§10, `13` §11).

## 6. Lock ordering (deadlock avoidance)

Global rule: **acquire locks in this order, and never in the reverse order in any
code path.**

```
1. advisory lock (event-scoped purge / mapping append)     -- if needed
2. nodes (row)            [rare; enroll/revoke paths]
3. node_boot (row, FOR UPDATE)                            -- per-node serialization point
4. enroll_tokens (row, FOR UPDATE)
5. key_rotations (row, FOR UPDATE)
6. purge_ops (row, FOR UPDATE)
7. event_catalog (row)
8. payload/history tables (row insert/delete; no cross-row ordering guarantee)
```

Notes:

- **Never** take a `node_boot` lock while holding a `purge_ops` lock for a
  different event, and never take two `node_boot` locks in one transaction: the
  ingest path is single-node by construction, so a second node's high-water must
  be a separate transaction.
- Retention and purge delete payload rows **after** they hold their own
  serialization lock and never need a `node_boot` lock; a purge must not block
  ingest on the same node longer than one transaction (bounded batches).
- Deadlock (`40P01`) is a **bug signal**, not a routine outcome: it is retried
  (§7.4) **and** counted; a repeating deadlock fails E2 until the ordering is
  fixed. Retrying must never be the mitigation for a bad order.

## 7. Idempotence, retry, timeouts and cancellation

### 7.1 Idempotence keys (frozen; storage must preserve them)

| Key | Uniqueness | Purpose |
| --- | --- | --- |
| `(node_id, report_id)` → `body_sha256` | global, non-partitioned | report idempotency; same id + different hash ⇒ `report_conflict` |
| `(node_id, nonce)` → fingerprint | global | replay window (24 h retention); full-fingerprint comparison must match or the attempt is rejected |
| `(node_id, boot_gen, boot_id, seq)` → fingerprint | global | exact-retry classification; different fingerprint ⇒ `sequence_conflict` |
| `node_boot(node_id)` → `highest_gen`, `boot_id`, `last_seq` | global | sole generation/sequence authority |
| `enroll_tokens(token_hash)` | global | single-use token; `used_at` set once |
| `(node_id, nonce)` on `key_rotations` | global | rotation intent idempotence |
| `(seq, record_hash)` on the ledger | file + mirror | append idempotence across crash-retry |
| `purge_confirmations.confirmation_id` | global | single-use purge receipt |

**Rule:** every idempotence key is enforced by a **global, non-partitioned**
unique constraint or primary key (`11` §12), never by a partition-local index.

### 7.2 Replay classification order (must not change)

`report_dedupe` is consulted **before** payload writes so a duplicate never
reaches a payload insert; `nonce_dedupe` and `seq_dedupe` are consulted in the
transaction that wins the `node_boot` lock. The classification vocabulary
is the frozen closed set in `04` §8 / `contracts/v1/error.schema.json`; the
subset relevant here is `accepted`, `duplicate`, `stale_ignored`,
`report_conflict`, `sequence_conflict`, `nonce_reuse`, `stale_boot_generation`,
`boot_identity_conflict`, `revoked_key`, `token_used`, `stale_timestamp`,
`duplicate_header`, `invalid_request`, `rotation_*`. That list is illustrative —
the schema file is normative — and the vocabulary is **not** extended by the PG
work. A new PG-specific error must be mapped onto an existing closed code or the
request fails closed with `503`.

### 7.3 Retry policy

| Condition | Behaviour |
| --- | --- |
| `40001 serialization_failure`, `40P01 deadlock_detected` | retry the **whole transaction** from the start (the in-transaction decision is recomputed under the new snapshot — never reuse a stale `protocol.Evaluate` result), bounded attempts, jittered backoff, total deadline from the request context |
| `57014 query_canceled` due to a store-set timeout | closed `503 storage_unavailable`; **not** retried inside the handler beyond the same bounded budget |
| Unique violation (`23505`) | **semantic outcome**, never retried as transient: mapped to the frozen closed code for that key |
| `40001` on a *security mutation* | retry is allowed **only** because the ledger append is idempotent by `(seq, record_hash)`; the ledger must be re-read before retry so no duplicate record is appended |
| connection failure before `COMMIT` was sent | safe to retry (transaction not committed) |
| failure while/after `COMMIT` was sent | **ambiguous commit** → §7.5 |

Bounded retry means: max attempts and max elapsed are configuration values with
defaults recorded in the runbook; exhausted retries yield a closed `503` and an
alert counter. `UNMEASURED — requires E4 evidence` for the actual latency impact
of retries at load.

### 7.4 Timeouts (per role/pool, not global guesses)

| Setting | Intent | Value |
| --- | --- | --- |
| `statement_timeout` | a single ingest/admin statement cannot run unbounded | set per pool; default recorded in the runbook |
| `lock_timeout` | a blocked lock becomes a fast closed error instead of a queue | shorter than `statement_timeout` |
| `idle_in_transaction_session_timeout` | a leaked transaction cannot pin WAL/bloat | set on the runtime role |
| `idle_session_timeout` (where available) | nothing held open by a dead client | set on the runtime role |
| `tcp_keepalives_*` / `connect_timeout` | detect a dead peer, bound connect | in the DSN/config |

Values are **UNMEASURED — requires E4 evidence** for tuning; the *presence* of the
timeouts is a hard requirement at E3.

### 7.5 Cancellation

Cancellation propagates from the HTTP request context into `pgx` (query context
cancellation → PG `57014`). Rules:

- A cancelled statement is rolled back; the response is a closed error; **no ACK**.
- Cancellation of a **security mutation** after the ledger append but before DB
  commit leaves a ledger record with no DB effect. That is the designed,
  idempotent-retry state (`05` §6.3) — it must **not** be "cleaned up" by deleting
  the ledger record.
- Client disconnect must never be treated as a commit or as a failure of a
  commit; the outcome is re-derived by idempotency re-read (§7.6).

### 7.6 Ambiguous commit recovery (normative algorithm)

Applies whenever the driver reports an error on/after `COMMIT` (connection reset,
network timeout, context deadline, pool connection invalidated) — i.e. the commit
outcome is **unknown**.

```
1. Do NOT emit an ACK and do NOT report failure-as-final.
2. Roll back / discard the connection (it is in an unknown state; never reuse).
3. Re-resolve the outcome idempotently, on a fresh connection, under the same
   request deadline budget:
   a. read report_dedupe(node_id, report_id):
      - row exists AND body_sha256 matches  => the transaction DID commit
        => the correct response is `duplicate` (the frozen exact-retry result,
           `04` L291–294); no second payload write, and no other result code.
      - row exists AND body_sha256 differs  => `report_conflict` (do not commit).
      - row absent                          => the transaction did NOT commit
        => safe to retry T-INGEST from scratch (bounded).
   b. if the request was a security mutation: re-read the ledger file for the
      intended (seq, record_hash); if present the DB commit is re-attempted
      idempotently (mirror insert `ON CONFLICT (seq) DO NOTHING`); if absent the
      whole operation is retried from the ledger append step.
4. If re-resolution itself fails (DB unreachable) the response is
   `503 storage_unavailable` — no ACK — and the agent retries later with a fresh
   nonce/seq, which resolves to `duplicate` if the earlier commit had succeeded.
```

**Prohibited resolutions:** assuming success, assuming failure, writing the
payload twice, compensating by deleting the dedupe row, or "retrying with a new
`report_id`". The `report_id` is the agent's, and the Center never rewrites
identity.

## 8. Durability coupling (see `11` §8 for the full list)

- The transaction is only considered successful if `COMMIT` returned without
  error **and** the cluster has `synchronous_commit=on`/`fsync=on` verified at
  startup. An `ACK` is emitted only after that.
- `COMMIT … AND CHAIN`/`commit_delay` optimizations are permitted **only** if
  every ACK still follows a confirmed durable commit; a batching scheme that
  ACKs before commit is forbidden (U6).
- `LISTEN/NOTIFY`, `NOTIFY`-based work queues and `pg_background`-style async
  work are **not** used for contract durability: a notification is not a durable
  record.

## 9. Pool sizing and workload isolation

### 9.1 Separate pools per workload

| Pool | Workload | Why separate |
| --- | --- | --- |
| `ingest` | `T-INGEST`, `T-ENROLL`, `T-ROTATE` | latency-critical; must not queue behind a dashboard query |
| `web` | dashboard/history/admin reads (`monitoring.go` query set), `T-ADMIN-WRITE`, `T-AUTH` | bursty read latency; may be slow without hurting ingest |
| `maintenance` | retention batches, purge phases, partition maintenance, backups (coordination only) | long-running; must not starve either plane |
| `backup`/`ops` | `pg_basebackup`/`pg_verifybackup` connections under `umc_backup` | separate credential and connection budget |

### 9.2 Sizing policy (not a measurement)

- `pgxpool` `MaxConns` per pool is set explicitly (never a library default), and
  the **sum of all pool maxima plus operator sessions must stay below
  `max_connections`**, with headroom for maintenance and a superuser reserve of
  at least 3 (`superuser_reserved_connections`). Exceeding `max_connections`
  mid-operation is a production outage; it must be arithmetically impossible by
  configuration, and asserted at startup (a config check that refuses to start
  if the sum exceeds the budget).
- Ingest pool sizing is bounded by the number of concurrent HTTP requests the
  ingest listener admits, **not** by node count. If admission control admits more
  requests than the pool, requests queue — which is a latency defect measured at
  E4, not a correctness defect (each request still gets a transaction).
- Every pool sets `MaxConnLifetime` and `MaxConnIdleTime` so a role/password
  change and a network blip converge without a restart; `HealthCheckPeriod` is
  set. `MaxConnLifetime` must be shorter than any credential rotation window.
- A per-query `context` deadline always exists; no query runs on
  `context.Background()`.

Values (`MaxConns`, lifetimes, admission limits) are
`UNMEASURED — requires E1/E4 evidence`; the *separateness* and the
`max_connections` arithmetic are hard requirements now.

### 9.3 Isolation guarantees that must hold

1. A retention batch or a purge phase cannot exhaust the `ingest` pool (separate
   pool + statement timeouts).
2. A dashboard query cannot hold a lock that blocks ingest: read paths use plain
   `SELECT` (no `FOR UPDATE`), and any read that needs `FOR UPDATE` belongs to a
   write transaction.
3. A backup (`pg_basebackup`) cannot starve the runtime: it is rate-limited and
   scheduled outside the retention window.
4. No advisory lock is held across a pool boundary (they are
   transaction-scoped/`xact`).

## 10. Maintenance policy

| Item | Policy |
| --- | --- |
| **Autovacuum** | enabled; **no** table-level `autovacuum_enabled=false` on any contract table (that is a bloat/transaction-ID-wraparound hazard and is forbidden without a new ADR). Per-table `autovacuum_vacuum_scale_factor`/`analyze_scale_factor` tuning is allowed for high-churn tables and recorded. |
| **ANALYZE** | autovacuum covers it; a manual `ANALYZE` runs after a large migration or a bulk retention delete so the planner is not working from stale statistics. |
| **Bloat** | monitored (`pg_stat_user_tables` dead tuples, table vs index size); a bloat alert is an alarm, not an automatic rewrite. `pg_repack` is **not** introduced (`11` §7). |
| **Checkpoints** | `max_wal_size` bounded so WAL stays inside the disk budget (replacing SQLite `wal_autocheckpoint`); `checkpoint_timeout`/`checkpoint_completion_target` tuned so checkpoint I/O does not spike ingest latency. `WAL` volume and checkpoint duration are `UNMEASURED — requires E4 evidence`. |
| **WAL archiving** | `archive_mode=on`; a failing `archive_command` blocks WAL recycling (fail-closed) and alarms; the archive backlog counts against the disk budget. |
| **Partition maintenance** | future partitions created ahead of the retention horizon + 1 month; a missing future partition is an alarm; a `DEFAULT` partition containing rows is an alarm; partition drop follows the §13 guard in `11`. |
| **`VACUUM FULL`** | **only** in a declared maintenance window, with explicit operator approval, `free_space >= (relation size + 10 %)`, no backup running, ingest paused or degraded per the disk-pressure policy, and an audit record. It takes an `ACCESS EXCLUSIVE` lock — a user-facing outage — so it is never automatic and never triggered by an alarm alone. |
| **`REINDEX`** | `REINDEX INDEX CONCURRENTLY` where available for a bloat-driven rebuild; a blocking `REINDEX` follows the same maintenance-window rule as `VACUUM FULL`. |
| **Index creation** | `CREATE INDEX CONCURRENTLY` for large tables; the migration runner must support a non-transactional step and detect a failed/invalid concurrent index (`indisvalid=false` is an alarm and a retry, not a silent success). |
| **Statistics/plan regression** | a plan regression on a monitoring query is measured at E4 (bounded time), not papered over with `enable_seqscan=off`. |
| **Health self-monitoring** | loopback-only health carries: DB reachable, replication/WAL archive status, last successful retention, last successful backup + verification, disk free, pool saturation, long-running transaction count, deadlock counter — closed codes only (`05` §6.4 L252–257 retained). |

## 11. Disk-pressure behaviour mapping

The frozen degradation order (`05` §3 rule 5 L72–76) is **unchanged**. Only the
mechanism is re-expressed:

| Alarm / level | Frozen behaviour (unchanged) | PostgreSQL-specific mechanism |
| --- | --- | --- |
| warn 70 % | alarm | cluster+WAL+backup+base-backup measured as one budget; `pg_database_size` + `pg_wal` + backup dir |
| 80 % | client summaries older than 7 d → daily aggregates; metric rollups older than 7 d → 5-minute granularity | same retention/rollup jobs; additionally stop creating speculative future partitions beyond the horizon and prioritize archiving a WAL backlog |
| 90 % | stop accepting client summaries | same; **never** disable `archive_mode` or `synchronous_commit` to save space — that trades durability for disk, which U1–U7 forbid |
| 95 % | emergency latest-only writes | same; an emergency mode that would write unlogged/temp data is forbidden |
| never | delete data `< 24 h`; delete `events_history` before its policy boundary; silent skip | unchanged; a `VACUUM FULL`/`REINDEX` is **not** a disk-pressure remedy (it needs free space ≥ the relation) and must not be run in an emergency |
| always | raise an alert | unchanged |

Additional PG-specific rules:

1. **WAL is a first-class term in the budget.** `max_wal_size` + archive backlog
   must be bounded so WAL cannot consume the retention/backup space; a WAL
   backlog alarm fires before the disk alarm.
2. **Backups never fill the disk below the emergency floor** (`05` §4 L147–149);
   a failed backup is reported, not silently overwritten.
3. Space freed by a partition drop is reported (row count + bytes) in the
   retention run and audit record; reclaimed space is **not** counted as
   retention headroom until the files are actually released and `VACUUM`/drop
   completes — no optimistic capacity accounting.
4. `pg_wal` growth from a stalled replica/archive is the most likely real-world
   disk emergency; it must have a documented operator action that is **not**
   "turn off durability".

## 12. Verification requirements for this document

| Area | Test (E-gate) |
| --- | --- |
| Types/bounds | `information_schema.columns` + `pg_constraint` assertions: no `TEXT`/`NUMERIC`/`REAL` for protocol numbers; `MAX_NUMERIC` round-trip; `MAX_NUMERIC+1` rejected before conversion (E1/E2) |
| NULL vs zero | explicit tests that a missing metric stores `NULL` and is never coerced to `0`; availability enums are not booleans (E1/E2) |
| Timestamps | every contract timestamp column is `BIGINT`; a session `TimeZone` change does not alter stored or compared values (E1) |
| BYTEA | byte-exact round-trip of the signed body; `body_sha256` recomputation matches (E1/E2) |
| JSONB | no dedupe/high-water/identity decision reads JSONB; a JSONB projection cannot reconstruct canonical bytes (E2; a test that tries and fails is the evidence) |
| Immutability | `UPDATE`/`DELETE`/`TRUNCATE` attempts on mapping tables → rejected except during `mapping\|finalizing` purge (E2) |
| Transaction boundaries | each T-* boundary is atomic under an injected failure at every step; no ACK on any failure (E2/E3) |
| Lock ordering | a 2-writer concurrency harness cannot deadlock under the documented order; a deliberately reversed order is detected as a bug (E2) |
| Idempotence | replay all frozen REC cases + duplicate/conflict matrix on PG (E2) |
| Ambiguous commit | simulate a `COMMIT`-then-connection-loss and a pre-commit loss; outcomes resolve to `duplicate`/`accepted`/`503` correctly, and never a double write (E3) |
| Pool/workload | a retention batch and a purge do not raise ingest p95 above its gate; pool maxima sum < `max_connections` (E4) |
| Maintenance | checkpoint blast radius, autovacuum under load, a `VACUUM FULL` rehearsal in a window, concurrent index build (E4/E5) |
| Disk pressure | accelerated fill to each threshold; degradation order observed; no durability setting changed (E4) |

None of these tests exist yet. Status of every gate: `NOT-RUN`
([14](14-postgresql-migration-and-acceptance-matrix.md) §8).
