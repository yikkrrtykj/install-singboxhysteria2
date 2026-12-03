# UM-E checkpoint — 2026-12-03 (Owner Decision: remaining gates)

Bound to HEAD **`c255ef9e`** on `codex/um-e-postgresql-qualification` (PR #140, still Draft).
This checkpoint covers the round that took the Owner's remaining-gate decision: capacity rebase,
partitioning, E2.6, E5.7, E2 disk enforcement, E6.1.

## Commits in this round (all pushed, fast-forward, no force)

| Commit | What |
| --- | --- |
| `2e62aed0` | real monthly range partitioning for the six telemetry tables; bounded safe retry on the production write paths |
| `7b311bd7` | versioned security-fact identity, executable replay, role/forensic escalation fixes |
| `1dccbf6b` | E2 disk-pressure enforcement; E6.1 receipt-anchored purge guards |
| `328ab71f` | evidence pack for the above, and the partition entry corrected |
| `c255ef9e` | fix: a decided protocol conflict must reach the caller with its outcome |

## Gate state at this checkpoint

| Gate | State | Basis |
| --- | --- | --- |
| **E2.6** production transaction retry | **MET** | `runBoundedWrite` on `ApplyIngest`/`ApplyTransport`; stable `txOperation` identity; `AppendFactOnce`; ambiguous-commit high-water; 7 gates through real entry points with real triggers |
| **E5.7** security-fact replay | **MET (precise facts only)** | versioned `SecurityFactTarget`; v1 refused, not guessed; durable high-water (migration 3); real dump→mutate→restore→quarantine→replay drill; siblings untouched |
| **Partitioning** (Owner Decision B) | **IMPLEMENTED + gated** | migration 2; 6 tables monthly UTC; 8 gates on PG 17.8; 23514 fail-closed; drop guard; `(tableoid, ctid)` defect found and fixed |
| **E2 disk pressure** | **PARTIAL** | emergency rung ENFORCED (9 gates); 80 %/90 % rungs unimplemented, declared deviation (`docs/um-e/disk-pressure.md`) |
| **E6.1 role/forensic** | **PARTIAL — one OPEN exposure** | audit cutoff clamped server-side; forged-`purge_ops` walk refused; **forged-`purge_confirmations` still works** (`docs/um-e/forensic-authorisation.md`) |
| **E1 capacity** | **BASIS AMENDED / NOT MEASURED** | budget is 32 GiB active / 64 GiB combined; no run at the amended shape on the partitioned schema |
| 24 h soak | **NOT PASS** | interrupted by the host at ~19 h; crash recovery PASS; two 1 h runs pass |

## Test evidence at this checkpoint

`internal/store` on PostgreSQL 17.8, run from the package directory:
**171 PASS · 0 FAIL · 47 SKIP.**

The 47 skips are privileged gates that each require their own opt-in flag
(`UM_E_FORENSIC_GRANTS`, `UM_E_BACKUP`, `UM_E_SOAK`, `UM_E_ROLE_DEPLOY`, `UM_E_RETENTION`,
`UM_E_LOAD`, `UM_E_CAPACITY`, …). They were run separately in this round and pass:
9 disk-pressure, 7 E6.1, 19 `internal/recovery`.

Two run-environment facts worth keeping, because both produced *false failures* this round and
neither was a code defect:

1. **Working directory matters.** `TestReviewedHBAPolicyIsStrong` resolves
   `../../deploy/postgres/pg_hba.reviewed.conf` relative to the process CWD. Running a
   prebuilt binary from `/tmp` fails it for a path reason. Run from `um/internal/store`.
2. **Test DSN must be the migrator.** `OpenForTest` creates a private schema per test, so
   `umc_runtime` fails with `42501 permission denied for database`. Use
   `UM_TEST_POSTGRES_DSN=postgres://umc_migrator:…`.

## The one real regression found this round, and what it teaches

The retry wiring swallowed the protocol's decision. `runBoundedWrite` treats an error from the
attempt closure as "retry", and both paths returned a zero `Result` whenever the closure errored.
But a transport/ingest **conflict** is not a failed transaction: nothing committed, the protocol
reached a real outcome, and the node needs that outcome (`stale_boot_generation`,
`boot_identity_conflict`, sequence gap). The node was being told nothing at all.

Caught by the B1 transport conformance suite — three tests that exist precisely to notice a
decision going missing. **"Did not commit" and "decided against you" are different answers**, and
the fix keeps them apart: a decided conflict returns its Result *and* its error; a real failure
still returns no Result.

This is worth recording because it is the shape of error a retry refactor produces: the code is
not wrong about the transaction, it is wrong about *which* errors are decisions.

## What is still genuinely open

1. **E6.1 forged receipt** — needs an Owner decision on an authorisation credential outside the
   database. Not an external-environment item. Options analysed in
   `docs/um-e/forensic-authorisation.md` §2.4.
2. **E2 80 %/90 % rungs** — need an Owner decision on whether lossy coarsening of stored data is
   acceptable.
3. **E1 measurement** at the amended 32/64 GiB shape on the partitioned schema.
4. **24 h soak** — completion belongs to final release acceptance; do not re-run immediately.
5. Genuine external-environment items (Windows GUI client, off-host backup, production host
   deployment/upgrade, Cloudflare/DNS/certificate).

## CI at this checkpoint

39 checks queued/in progress at the time of writing; one job already green
(`linux-singbox-serviceapi-lab`). The final result is recorded separately rather than guessed
here.