# E6.1 — forensic authorisation: what the receipt anchor closes, and what it does not

**Status: PARTIAL — the op-forgery path is CLOSED and proven; the receipt-forgery path is still
OPEN, reproduced, and recorded here as a named exposure.**

This page exists because an honest gate report cannot say "the forensic guards are now
unforgeable" when a second, cheaper forgery exists. It records both the fix that holds and the
hole that remains.

## 1. The finding this round was asked to check

The Owner decision required verifying the `current_setting` / `set_config` retention-cutoff design
and the `purge` finalizing guard, on the premise — stated explicitly in the decision — that

> a plain PostgreSQL custom GUC is not a trusted authorisation credential.

That premise was correct, and it was reproduced against the real `umc_runtime` role.

### 1.1 The audit-retention GUC (CLOSED)

`umc_admin_audit_delete_guard` decided whether a delete was authorised from
`current_setting('umc.retention_cutoff_seconds')`, a value the *caller* sets. A serving credential
could therefore declare any cutoff it liked and delete recent audit rows.

Proven, then fixed: the guard now clamps the caller's value to a server-side floor —

```sql
server_cutoff bigint := floor(extract(epoch FROM now()))::bigint - 15552000;  -- now-180d
IF cutoff > server_cutoff THEN cutoff := server_cutoff; END IF;
```

so a request to delete "everything up to 999999999999" is clamped to "everything older than 180
days", and the recent rows survive. Retention still prunes genuinely expired rows, which is the
half a naive clamp would have broken. Tested by `TestForensicEscalation*`.

### 1.2 The purge state machine (PARTIALLY CLOSED — see §2)

The forensic guards authorised deletion from `purge_ops` alone: "is there an op for this event in
`mapping`/`finalizing`?". `purge_ops` is writable by the serving role, so a stolen serving
credential could manufacture that state and then delete or rewrite things it was never authorised
to touch:

```sql
INSERT INTO purge_ops(... state='purging' ...);
UPDATE purge_ops SET state='mapping';        -- legitimate transition
UPDATE purge_ops SET state='finalizing';
DELETE FROM node_config_history WHERE event_id = '<any event>';   -- succeeded
UPDATE purge_tombstones SET actor='forged';                        -- succeeded
```

Note that *walking the machine forward is itself the legitimate path*, so a forward-only guard
could never have been the answer.

## 2. The fix, and exactly how far it reaches

### 2.1 What is now enforced

`purge_ops` may only enter `finalizing` while a **consumed confirmation receipt naming that op**
exists, and the two forensic guards require the same join:

```sql
JOIN purge_confirmations c
  ON c.consumed_by_op_id = p.op_id
 AND c.event_id          = p.event_id
 AND c.action            = 'event_purge'
 AND c.consumed_at IS NOT NULL
```

Proven against the real `umc_runtime` role:

| Attack | Result |
| --- | --- |
| Forge `purge_ops` and walk it to `finalizing` | **REFUSED** — `purge % for event % has no consumed confirmation receipt` |
| Delete `node_config_history` with a forged op in `mapping` | **REFUSED** — `node_config_history is append-only outside an authorized purge` |
| Rewrite `purge_tombstones` with a forged op | **REFUSED** |
| The legitimate handshake (receipt consumed by this op) | **ALLOWED**, walks to `finalizing` and deletes |

Migration 4 re-creates the three guards and a test asserts the upgraded bodies are
*rule-identical* to a fresh v1 install (`TestMigrationFourMatchesTheV1Guards`), so a fresh database
and an upgraded one cannot enforce different rules.

### 2.2 What was open until E6.1 — the receipt forgery, and how it closed

`purge_confirmations` **was** writable by the serving role. Contract `13` §4.2 requires the
authorised purge, which "runs as `umc_runtime`", to consume a receipt — so the role needed INSERT
and UPDATE on that table. That same grant let a stolen serving credential **manufacture the
receipt instead of consuming one**, and the anchor then held vacuously:

```sql
BEGIN;
INSERT INTO purge_ops(... state='purging' ...);
INSERT INTO purge_confirmations(... consumed_at=2, consumed_by_op_id=<that op> ...);
UPDATE purge_ops SET state='mapping';
UPDATE purge_ops SET state='finalizing';                    -- was ALLOWED
DELETE FROM node_config_history WHERE event_id='<any>';     -- was ALLOWED, 1 row deleted
COMMIT;
```

Reproduced against the live role. It was pinned by a test that *failed loudly* if the guard was
ever strengthened, so the exposure could not be quietly forgotten and could not be mistaken for a
pass.

**It is now CLOSED, by the Owner's decision A (2026-12-03): a separate privileged operations
credential, not a cleverer in-database token.** The Center holds two login roles — `umc_runtime`
for serving and `umc_security` for the operations that write the authorisation chain — and the
per-table privilege matrix in `um/internal/store/pg_grants.go` gives the serving role **no write
at all** on `purge_ops`, `purge_confirmations`, `purge_tombstones`, `event_catalog`,
`umc_users`, the session/preauth/scope tables or `security_replay_state`. The purge engine runs
on the security pool. The test that used to record the exposure is now
`TestForgedReceiptIsRefused`, and it requires a privilege refusal at every step.

The contract amendment is [um-127/16](../um/um-127/16-e61-privilege-boundary-amendment.md); it
states the threat model, the credential carriers and the deployment order, and it does **not**
claim to defend against a compromised Center process, host root or a superuser.

### 2.3 Why "just revoke the grant" was not the fix on its own

`REVOKE INSERT, UPDATE ON purge_confirmations FROM umc_runtime` **by itself** breaks the shipped
purge: the engine consumed its receipt in the same transaction that persists the op, as the
serving role. A revoke alone moves the failure from "an attacker can forge" to "the operator
cannot purge", and an earlier revision of `roles.sql` made exactly that class of mistake (a
default-privilege deny that left the serving role unable to UPDATE `capacity_state`,
`node_latest` or `report_dedupe`).

The revoke is therefore correct **only together with** moving the consuming code onto a
credential that is allowed to write. That is what E6.1 does: `b2_purge.go` opens every purge
transaction on `s.sec()`, `b4_purge_auth.go` issues and consumes receipts there, and the
behavioural gate `TestConsumedReceiptStillAuthorisesAPurge` proves the authorised path still
works on the security pool while `TestForgedReceiptIsRefused` proves the serving credential
cannot.

Nor is a same-database credential store a way out: `umc_users.password_hash` **was** equally
writable by the serving role, so an attacker holding that credential could overwrite a platform
admin's hash and obtain a *genuine* receipt through the UI. That link is closed too — the
serving role holds **no** privilege on `umc_users`, `umc_sessions`, `umc_preauth`,
`umc_recovery_codes`, `umc_totp_counters`, `umc_user_event_scopes` or `umc_meta`, asserted by
`TestServingRoleCannotForgeAnIdentity`. The general statement still stands and is why the fix is
structural: **any authorisation whose evidence lives in rows the serving role may write is
forgeable by that role.**

### 2.4 The options that were on the table

| Option | What it means | Outcome |
| --- | --- | --- |
| **A. Held-out admin secret** | The Center verifies a purge confirmation against a secret it holds outside the database (env/KMS/file with restricted ACL), not a row. | **Not needed.** The receipt still lives in the database, but only the security credential can write it, which is the property the option was reaching for. |
| **B. `SECURITY DEFINER` issuer + revoke** | Revoke DML on `purge_confirmations` from `umc_runtime`; issue/consume receipts only through a `SECURITY DEFINER` function owned by the migrator. | **Not used**, and the Owner directive preferred not to introduce `SECURITY DEFINER` by default. A separate credential achieves the same isolation without adding a privileged function to the frozen surface. |
| **C. Accept as a known limit** | Document that a stolen serving credential can forge a purge. | **Rejected by the Owner**: "不接受已知 forged receipt 风险". |
| **D. Privilege split (chosen)** | A second login role `umc_security`, held outside the serving configuration; a per-table privilege matrix; the purge engine and the authentication path routed onto it. | **Implemented and gated.** No wire change, no new background service, no superuser at runtime. |

### 2.5 What the split does not cover

Stated here so it is not over-read, and repeated in the amendment:

1. `umc_runtime` keeps INSERT on `security_ledger` and `admin_audit` — ingest appends those
   inside its own transaction, and the durable-ACK ordering requires the ledger fsync before that
   commit. Appending a fact authorises nothing; UPDATE and DELETE stay denied, and the
   independent ledger remains the authority across a restore.
2. Retention runs as `umc_security`, because it prunes `purge_confirmations`,
   `purge_tombstones` and `admin_audit` and writes `event_catalog.data_purged_at`.
3. An attacker who controls the whole Center process holds both credentials by construction.
   This is not defended against, and no claim is made that it is.

## 3. What the Center keeps doing regardless

- Every purge is audited (`admin_audit`), so a purge leaves a row — it is *detectable*.
- `purge_tombstones` is a permanent record naming the actor it claimed, which a reviewer can
  cross-check against `admin_audit`.
- Neither serving role can `TRUNCATE` anything, so the evidence cannot be erased wholesale.
- Neither serving role can drop or alter the guards: neither holds DDL.
- `umc_runtime` cannot `SET ROLE umc_security`: they are not members of each other.

These were the blast-radius limits while the exposure was open. They are now defence in depth.

## 4. Honest summary for the acceptance matrix

| Gate | State |
| --- | --- |
| Retention-cutoff GUC is not trusted | **CLOSED** — clamped server-side, proven |
| Forged `purge_ops` cannot unlock forensic deletion | **CLOSED** — `TestForgedPurgeStateCannotUnlockForensicDeletion` |
| Forged `purge_confirmations` cannot unlock forensic deletion | **CLOSED** — `TestForgedReceiptIsRefused` (was OPEN, then a recorded exposure; now a refusal gate) |
| A serving credential cannot forge an identity, session, scope or replay high-water | **CLOSED** — `TestServingRoleCannotForgeAnIdentity` |
| Fresh install and upgraded install enforce the same guards | **CLOSED** — `TestMigrationFourMatchesTheV1Guards`, plus the matrix re-applied on every migration run |
| Fresh install and upgraded install end with the SAME privileges | **CLOSED** — `TestGrantMatrixCoversEveryTable`, `TestGrantMatrixIsApplied`, `TestMigratorAppliesTheGrantMatrix` |
| Authorised purge still works end to end | **CLOSED** — `TestConsumedReceiptStillAuthorisesAPurge`, `TestSplitPoolsServeTheWholeProduct` |
| Serving still works end to end through the split pools | **CLOSED** — `TestSplitPoolsServeTheWholeProduct` |
