# UM-127 16 — E6.1 privilege boundary amendment

- Status: **AMENDMENT to [11](11-postgresql-architecture-adr.md) §10.1 and §10.5**, authorised
  by the Owner decision of 2026-12-03 (`OWNER DECISION — UM-E FINAL THREE-GATE CLOSURE` §2,
  "Owner Decision A"). It adds one role and one boundary; it changes no wire value, header,
  signing string, enum, cap, error code, retention number, quota, cadence or capacity budget.
- Supersedes: the `umc_runtime` grant row in `11` §10.1 (`SELECT/INSERT/UPDATE/DELETE on
  contract tables it needs`), which was implemented as an **unbounded** grant and is now a
  per-table, per-operation matrix.
- Implementation: `um/internal/store/pg_grants.go` (the matrix), `um/deploy/postgres/roles.sql`
  (roles only, no DML), migration 5, `um/internal/store/b2_purge.go` and the other
  `s.sec()` call sites (the routing).
- Evidence: §8 below. Every claim in this document is a test that runs in CI.

## 1. The defect this closes

The forensic guards authorised deletion from database state that the same credential could
write. Reproduced against the deployed `umc_runtime` role, before this amendment:

```sql
INSERT INTO purge_ops(op_id,event_id,actor,started_at,updated_at,state,phase)
  VALUES ('op','<any event>','thief',1,1,'purging','telemetry');
INSERT INTO purge_confirmations(confirmation_id,event_id,actor,action,state_fingerprint,
                                issued_at,expires_at,consumed_at,consumed_by_op_id)
  VALUES ('pc','<any event>','thief','event_purge','fp',1,9999999999,2,'op');
UPDATE purge_ops SET state='mapping'    WHERE op_id='op';
UPDATE purge_ops SET state='finalizing' WHERE op_id='op';
DELETE FROM node_config_history WHERE event_id = '<any event>';   -- succeeded
```

The second statement is the one that matters. Moving the anchor from `purge_ops` to the
consumed `purge_confirmations` receipt — which an earlier revision did — did **not** close
anything, because `purge_confirmations` was writable by the same role. Neither would protecting
the receipt alone: the same credential could rewrite `umc_users.password_hash`, mint an
`umc_sessions` row or add an `umc_user_event_scopes` entry and then obtain a **genuine** receipt
through the product's own preview handshake. The authorisation chain has to be closed end to
end, or the forgery simply moves one link earlier.

## 2. Threat model

**In scope.** An attacker who obtains the `umc_runtime` connection credential, but does **not**
obtain the Center host, the `umc_security` credential, or DBA/superuser access to the database.
Under this amendment that attacker can read telemetry, append telemetry, and serve traffic — and
cannot create, modify or consume any state that authorises a privileged operation.

**Out of scope, explicitly.** This amendment does **not** defend against:

- an attacker who controls the whole Center process (it holds both credentials by
  construction — see §6 residual 1),
- host root,
- a PostgreSQL superuser or the `umc_migrator` role,
- backup theft, or the ledger file's custody (`05` §6.2).

Claiming otherwise would be false. `11` §10.5's blast-radius table is amended accordingly
(§7).

## 3. Credential location

Two login roles, two connection strings, one database:

| Credential | Carrier | Held by |
| --- | --- | --- |
| `umc_runtime` | `UM_CENTER_PG_DSN` | the Center's serving pool |
| `umc_security` | `UM_CENTER_PG_SECURITY_DSN_FILE` (**preferred**) or `UM_CENTER_PG_SECURITY_DSN` | the Center's security pool only |

Rules:

1. **The two must not be readable together.** The split is a boundary only if a reader of the
   serving credential is not a reader of the security one. Supported carriers: a systemd
   `LoadCredential=` file (`$CREDENTIALS_DIRECTORY/…`) or a mode-`0600` file owned by the
   service account. An environment variable is supported for development only, because
   `/proc/<pid>/environ` is readable by anything running as the service account.
2. **An unreadable security credential is a hard startup failure, not a fallback.** A Center
   that silently collapses onto the serving pool when the security DSN is missing or unreadable
   has restored exactly the self-authorising configuration this amendment removes, and would do
   so invisibly. `OpenPostgres` refuses to start.
3. Neither role is a member of the other, in either direction. `SET ROLE` is the cheap
   escalation and membership is what enables it; this is asserted, not assumed (§8).
4. **The split is VERIFIED on the live connections at startup, not inferred from configuration.**
   `OpenPostgres` reads `current_user` on both pools and refuses to serve in two cases: a serving
   pool that authenticates as `umc_runtime` with no security pool (the matrix removed that role's
   write access to the chain, so every login, session, TOTP step and purge confirmation would fail
   at runtime with SQLSTATE 42501 — a product that looks broken instead of a deployment error that
   names the file to mount), and a security pool that authenticates as the SAME role as the
   serving pool (the self-authorising configuration this amendment removes, wearing the split's
   clothes). A single-role database remains supported when the connecting role is not
   `umc_runtime` — the developer, migration-tool and test paths. There is no override flag: the
   only way to run one role is to connect as a role that is not the serving role.

## 4. The authorisation boundary

`umc_runtime` holds **no write privilege at all** on any table that can be used to manufacture
or extend an authorisation:

| Table | Why it is closed to the serving role |
| --- | --- |
| `umc_users` | `password_hash`, `role`, `auth_epoch`, TOTP state. Write = become an administrator. |
| `umc_sessions`, `umc_preauth` | a forged session **is** a forged identity; a preauth token is the first half of one. |
| `umc_recovery_codes` | a recovery code is a password reset. |
| `umc_totp_counters` | the replay high-water; rewriting it re-arms a used code. |
| `umc_user_event_scopes` | scope is authorisation. |
| `umc_meta` | master-key ciphertext. |
| `purge_ops`, `purge_confirmations`, `purge_tombstones`, `event_graveyard` | the purge state machine, the receipt, and the permanent record of a purge. |
| `event_catalog` | `state` and `purge_after` decide **when** retention deletes an event's data; a write here steers deletion. |
| `security_replay_state` | the restore-time high-water; raising it makes replay skip the facts a restore must reconcile. |

Everything else is granted per operation, not per table:

- append-only for facts (`security_ledger`, `node_config_history`, `route_mapping_*`,
  `seq_dedupe`, `nonce_dedupe`),
- read-write for serving state (`nodes`, `node_keys`, `node_boot`, `node_configs`,
  `node_latest`, …),
- `SELECT`-only for the purge and lifecycle tables the guards must *evaluate*.

`umc_security` holds the writes the serving role no longer has, and is a superset of it on every
table it shares — otherwise an operation moved onto it would start failing. It is privileged in
what it may **write**, not in what it may **administer**: no DDL, no `TRUNCATE`, no superuser, no
`BYPASSRLS`, no `CREATEDB`/`CREATEROLE`/`REPLICATION`.

**TRUNCATE** is denied to both roles on every relation in the schema. It is the one privilege
whose absence is load-bearing on its own: a role that can `TRUNCATE` erases a forensic table
without ever touching a row-level guard.

**Partitions inherit.** A `DELETE`/`INSERT`/`UPDATE` addressed to a partitioned parent is checked
against the *parent's* privileges, so a monthly leaf created later needs no grant of its own —
verified directly, including that a direct reference to the leaf is refused. This is what makes
"no default privileges" safe: `ALTER DEFAULT PRIVILEGES` is no longer needed for partitions, and
its removal cannot silently strand future months.

**Fail-closed for new tables.** The matrix is re-applied after *every* migration run, not only by
migration 5. A table added by a future migration that nobody classified gets **no** privilege for
either role, and serving fails until it is classified. The alternative — the old default grant —
gave the new table to the serving credential without anyone asking whether that was safe.

**The re-apply is owner-only, and says so.** `REVOKE` may only be issued by a table's owner, so
the re-apply renders the matrix **only for the relations the connecting login owns** and names
the rest. This is not a convenience: the Center normally connects as `umc_runtime`, which owns
nothing, and before this rule the re-apply aborted on statement 13 of 161
(`REVOKE ALL ON TABLE umc_users FROM umc_runtime`, SQLSTATE 42501) and took the **start** down
with it on a database whose grants were already correct. A role that owns none of the classified
tables now logs one line and serves. Two properties are preserved rather than traded away:

- a classified table that does **not exist** is a hard error, not a skip — an incomplete schema
  must not be reported as "privileges installed";
- a table owned by another role is logged by name, so "0 of 42 applied" and "41 of 42 applied,
  one owned elsewhere" cannot be confused in a support transcript.

**What the matrix does not express.** Column-level privileges are not used: the split is per
table. Where a table mixes an authorisation column with an operational one, the table is closed
and the operation moves to the security pool (e.g. `umc_users.last_login_at` is written by the
authentication path, which is a security-pool path).

## 5. Deployment

Documented order, and step 2 is **not optional**:

1. `um/deploy/postgres/roles.sql` as superuser. It creates the login roles, sets their
   attributes, grants `USAGE` on the schema and **grants no table privileges at all**.
2. The Center **once** with the `umc_migrator` DSN. This creates the schema and installs the
   privilege matrix (migration 5, then re-applied after every later migration).
3. The Center as `umc_runtime` with `UM_CENTER_PG_SECURITY_DSN_FILE` pointing at the
   `umc_security` credential.

Until step 2 runs, both serving roles hold nothing and the Center fails closed. That is the
intended behaviour of a provisioning step that has not happened, and it is visible rather than
silent.

**Upgrade.** An existing database has the old blanket grant. The matrix's `REVOKE ALL` +
`GRANT` per table is the only mechanism that can *remove* a privilege (`GRANT` cannot), so the
first migration run after upgrading converges the grants. Verified from a deliberately
over-granted state: `has_table_privilege('umc_runtime','purge_ops','UPDATE')` goes
`true → false`, and from `schema_postgres.sql` at version 1 → version 5.

## 6. Two bounded residuals, stated so they are not over-read

1. **`umc_runtime` keeps `INSERT` on `security_ledger` and `admin_audit`.** Ingest appends facts
   and audit rows inside its own transaction, and the durable-ACK ordering requires the ledger
   fsync to happen before that commit — so the append cannot be moved to another pool without
   breaking atomicity. Appending a fact authorises nothing: `UPDATE` and `DELETE` stay denied, and
   the **independent** ledger remains the authority across a restore, so a forged in-database
   mirror row is not believed by the restore gate. (`DELETE` on `admin_audit` belongs to the
   security role, because the 180-day retention sweep opens `s.sec()`; an earlier revision of the
   matrix granted it to both, which would have let a leaked serving credential erase the audit
   trail that makes a purge reviewable — exactly the residual this paragraph says does not exist.)
2. **Retention runs as `umc_security`.** It prunes `purge_confirmations`, `purge_tombstones` and
   `admin_audit`, it prunes its own `retention_runs` records, and it writes
   `event_catalog.data_purged_at`. It is the authorised deletion engine, not a serving path.
   Keeping it on the serving credential would have forced those tables to stay writable by
   `umc_runtime`, which is the hole. `retention_runs` therefore lost its serving `DELETE` in the
   same pass: the serving path only appends to it (a dropped partition records its own run), so
   the privilege was a leftover from the single-role design, not a requirement.

Neither residual lets a serving credential manufacture an authorisation. Both are asserted by
the gate, not merely described.

## 7. Amendment to `11` §10.5 (blast radius)

| Compromise | Exposure **after** this amendment |
| --- | --- |
| `umc_runtime` credential theft | monitoring data reachable by the serving role; **no** ability to authorise a purge, archive an event, create a session, change a password, change a scope, or raise the replay high-water. Rotation is still a documented operational step. |
| Center process compromise | unchanged and still worst-case: the process holds both credentials by construction. This amendment does not claim otherwise. |

## 8. Evidence

| Claim | Gate |
| --- | --- |
| every schema table is classified; no phantom entries | `TestGrantMatrixCoversEveryTable` |
| the live catalogue matches the matrix (42 tables × 2 roles × 7 privileges) | `TestGrantMatrixIsApplied` |
| the migrator installs the matrix through the real migration path | `TestMigratorAppliesTheGrantMatrix` |
| the two roles are not interchangeable and neither is reachable from the other | `TestGrantMatrixRolesAreNotInterchangeable`, `TestRoleMatrixIsEnforced` |
| the forged purge state is refused at every step | `TestForgedPurgeStateCannotUnlockForensicDeletion` |
| **the forged receipt is refused** (this test previously recorded the forgery as a known open exposure) | `TestForgedReceiptIsRefused` |
| a serving credential cannot forge an identity, session, scope or replay high-water | `TestServingRoleCannotForgeAnIdentity` |
| the authorised purge still works, on the security pool | `TestConsumedReceiptStillAuthorisesAPurge` |
| auth, lifecycle, retention and purge still work end to end through the split pools | `TestSplitPoolsServeTheWholeProduct` |
| retention and the purge can still delete what they own, and cannot rewrite it; the serving role can do neither | `TestRetentionAndPurgePathsStillWork` |
| a route mapping is append-only for both roles, and its purge `DELETE` is the security role's | `TestRouteMappingPurgeDeleteBelongsToTheSecurityRole` |
| the matrix is re-applied by a login that owns nothing without failing the start | `TestSplitPoolsServeTheWholeProduct` (opens as `umc_runtime` on a migrator-owned schema) |
| the serving role can still mutate what it needs | `TestServingRoleCanStillMutateOrdinaryTables` |
| an unreadable or empty security credential file is a startup error, and "not configured" is not | `TestUnreadableSecurityCredentialRefusesToStart` |
| the same credential on both pools is refused before any migration runs | `TestSameRoleOnBothPoolsIsRefused` |
