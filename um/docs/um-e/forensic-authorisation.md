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

### 2.2 What is still open — the receipt forgery

`purge_confirmations` is **writable by the serving role**. Contract `13` §4.2 requires the
authorized purge, which "runs as `umc_runtime`", to consume a receipt — so the role needs INSERT
and UPDATE on that table. That same grant lets a stolen serving credential **manufacture the
receipt instead of consuming one**, and the anchor then holds vacuously:

```sql
BEGIN;
INSERT INTO purge_ops(... state='purging' ...);
INSERT INTO purge_confirmations(... consumed_at=2, consumed_by_op_id=<that op> ...);
UPDATE purge_ops SET state='mapping';
UPDATE purge_ops SET state='finalizing';                    -- ALLOWED
DELETE FROM node_config_history WHERE event_id='<any>';     -- ALLOWED, 1 row deleted
COMMIT;
```

**Reproduced against the live role** in this round. It is pinned by
`TestForgedReceiptStillUnlocksForensicDeletion`, which *fails loudly* if the guard is ever
strengthened — so the exposure cannot be quietly forgotten and cannot be mistaken for a pass.

### 2.3 Why "just revoke the grant" is not the fix

`REVOKE INSERT, UPDATE ON purge_confirmations FROM umc_runtime` breaks the shipped purge: the
engine consumes its receipt in the same transaction that persists the op, as the serving role. A
revoke moves the failure from "an attacker can forge" to "the operator cannot purge", and an
earlier revision of `roles.sql` made exactly that class of mistake (a default-privilege deny that
left the serving role unable to UPDATE `capacity_state`, `node_latest` or `report_dedupe`).

Nor is the same-database credential store a way out: `umc_users.password_hash` is equally writable
by the serving role, so an attacker holding that credential can overwrite a platform admin's hash
and obtain a *genuine* receipt through the UI. **Any authorisation whose evidence lives in rows the
serving role may write is forgeable by that role.** This is the general statement of the exposure,
and it is why §2.4 does not propose another in-database token.

### 2.4 What closing it actually requires (Owner decision)

| Option | What it means | Cost |
| --- | --- | --- |
| **A. Held-out admin secret** | The Center verifies a purge confirmation against a secret it holds outside the database (env/KMS/file with restricted ACL), not a row. The serving role cannot write it because it is not in the database. | A new secret to provision, rotate and back up; purge needs it at confirm time. |
| **B. `SECURITY DEFINER` issuer + revoke** | Revoke DML on `purge_confirmations` from `umc_runtime`; issue/consume receipts only through a `SECURITY DEFINER` function owned by the migrator, which the runtime may EXECUTE but not write around. | Grant/model change; the engine must call the function, and the function becomes part of the frozen surface. |
| **C. Accept as a known limit** | Document that a stolen serving credential can forge a purge, and rely on audit + the tombstone being detectable. | No code change; the exposure stays. |

None of these is implemented this round, because all three change an authorisation model that is
outside the approved scope. **This is a recorded deviation requiring an Owner decision, not a
completed gate.**

## 3. What the Center keeps doing regardless

- Every purge is audited (`admin_audit`), so a forged purge leaves a row — it is *detectable*,
  not silent.
- `purge_tombstones` is a permanent record; a forged purge writes a tombstone naming the actor it
  claimed, which a reviewer can cross-check against `admin_audit`.
- The runtime cannot `TRUNCATE` anything, so it cannot erase the evidence wholesale.
- The runtime cannot drop or alter the guards: it holds no DDL.

These reduce the *blast radius* of a forged purge. They do not prevent it.

## 4. Honest summary for the acceptance matrix

| Gate | State |
| --- | --- |
| Retention-cutoff GUC is not trusted | **CLOSED** — clamped server-side, proven |
| Forged `purge_ops` cannot unlock forensic deletion | **CLOSED** — proven against the real role |
| Forged `purge_confirmations` cannot unlock forensic deletion | **OPEN** — reproduced, pinned by a test that documents it |
| Fresh install and upgraded install enforce the same guards | **CLOSED** — `TestMigrationFourMatchesTheV1Guards` |
| Authorised purge still works end to end | **CLOSED** — `TestConsumedReceiptStillAuthorisesAPurge` |

**E6.1 therefore remains PARTIAL.** The two closed rows are real and proven. The open row is not
an external-environment item and must not be filed as one.