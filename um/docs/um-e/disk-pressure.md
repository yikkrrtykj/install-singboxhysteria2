# E2 — disk pressure: what the ladder now CHANGES, and what it still does not

**Status: PARTIAL — the emergency rung is ENFORCED; the 80 % and 90 % rungs remain an open,
declared deviation.**

This page exists because the code in `internal/store/disk_pressure.go` refers to it. It records,
without decoration, the difference between "the Center computes a number" and "the Center behaves
differently because of that number".

## 1. What was already there before this round

| Piece | State | Where |
| --- | --- | --- |
| The 70/80/90/95 ladder | IMPLEMENTED and tested | `internal/management/disk_pressure.go` |
| A real used-bytes measurement on PostgreSQL | IMPLEMENTED | `CapacityStatsExtended` uses `pg_database_size` + `pg_ls_waldir`; the SQLite path used to `os.Stat` a file that does not exist on PostgreSQL, so both read 0 bytes and no rung could ever fire. Fixed this round. |
| Alarm codes | IMPLEMENTED | `disk_emergency`, `disk_stop_summaries`, and the warning/degrade codes |
| An honest "cannot measure" answer | IMPLEMENTED | `UnmeasurableDiskPressure()` returns `unknown`, never `0 %` |
| **Any behaviour that changed because of the number** | **ABSENT** | `DegradeGranularity`, `StopClientSummaries` and `EmergencyLatestOnly` were computed, shown on the System page and asserted in tests — and read by nothing. |

A percentage that only decorates a dashboard is not an enforcement. That was the gate.

## 2. What this round enforces — the emergency rung

The two authenticated ingest paths now consult the ladder **at the moment of the write** (the gate
is a function, not a value captured at startup, because pressure is a property of the volume now):

- `Store.ApplyIngest` — rev-5/rev-6/rev-7 reports from an agent
- `Store.ApplyTransport` — the transport/overlay path

At the emergency rung both **refuse the write** and return `*IngestRefusedError`, which the caller
can map to a retryable status.

### Why refusal, and not "latest-only"

The contract words the 95 % rung as *"only latest-state data is retained"*. Implementing that
literally means **discarding** everything else. A lossy retention semantic for rev-7 traffic was
never approved, so implementing it would have been an unauthorised behaviour change introduced in
the same breath as the gate that was supposed to protect data.

Refusal is the safe reading of the same intent:

| Property | Refusal | "Latest-only" |
| --- | --- | --- |
| Data loss | none — the node still holds the report in its spool | the discarded reports are gone |
| Does the node get a false ACK? | no — it gets an error | it would get an ACK for data that was dropped |
| Is the decision reversible? | yes — the next attempt is judged on then-current pressure | no |
| Does it protect the volume? | yes — nothing more is written | yes |

`TestIngestRefusedErrorIsNotAValidationFailure` pins this: the refusal is retryable, and it must not
be mistaken for a malformed report, because a node that treats it as permanent will drop data it
could have kept.

### What the refusal is proven NOT to do

Each of these is a test, not a promise:

| Guarantee | Test |
| --- | --- |
| No false ACK | `TestIngestRefusedAtTheEmergencyRung`, `TestTransportAlsoRefusedAtTheEmergencyRung` |
| Nothing written to the database | same, asserted by row count |
| Nothing appended to the security ledger (durability is not traded for space) | `TestEmergencyRefusalAppendsNothingToTheLedger` |
| Only the emergency rung refuses | `TestLowerRungsDoNotRefuse` |
| `unknown` admits writes but is visibly NOT an all-clear | `TestUnknownPressureAdmitsButIsNotAnAllClear` |
| No gate (SQLite path, tests) means no refusal | `TestNoGateMeansNoRefusal` |
| The store's vocabulary and the management package's vocabulary cannot drift apart silently | `TestPressureClassVocabularyMatchesManagement` |
| The refusal is retryable, not a validation failure | `TestIngestRefusedErrorIsNotAValidationFailure` |

## 3. How the Center arms the gate

`cmd/um-center/main.go` installs the gate **only when the volume size is configured**:

```go
if management.VolumeTotalBytes() > 0 {
    st.SetIngestGate(func() store.PressureClass {
        health, herr := st.PGHealth(context.Background())
        if herr != nil || health.DatabaseSize <= 0 {
            return store.PressureUnknown        // cannot measure -> unknown, never "normal"
        }
        decision := management.EvaluateDiskPressure(
            health.DatabaseSize, management.VolumeTotalBytes(), management.SystemThresholds)
        return store.PressureClass(decision.Class)
    })
}
```

With no `UM_CENTER_VOLUME_TOTAL_BYTES` the Center logs that the gate is **NOT armed** and keeps
serving. That is deliberate: an unconfigured denominator must not be quietly replaced by a guess,
because a guessed total either fires alarms that are not real or hides pressure that is.

## 4. The open deviation — the 80 % and 90 % rungs

These are **reported, and not enforced**, and this is a recorded deviation rather than an
implementation choice:

| Rung | Contract behaviour | State | Why |
| --- | --- | --- | --- |
| 80 % | metric rollups coarsen to 5-minute granularity | NOT IMPLEMENTED | It is a lossy transformation of already-stored data. Coarsening means deleting or aggregating rows that exist. Not approved this round, and a half-version would look like enforcement while behaving differently from the contract. |
| 90 % | client summaries stop being produced | NOT IMPLEMENTED | Same class of change: it changes what is produced for later queries, and the summary pipeline's retention interaction was not approved. |

Making either of these refuse ingest instead would have been the cheapest way to make the table
look complete. It is not done, because a refusal at 80 % is not what the contract says and would
behave worse for the operator: it would stop data at a rung where the contract still accepts it.

**Consequence for acceptance:** E2 remains `PARTIAL`. The emergency rung — the rung that protects
the volume from exhaustion — is enforced and proven. The two data-reducing rungs are an open
deviation requiring an Owner decision on whether lossy coarsening of stored data is acceptable.

## 5. What the ladder must never do, and does not

- **Silently discard.** Nothing is deleted, truncated or rewritten under pressure.
- **Issue a false ACK.** A refused write returns an error.
- **Delete protected history.** Retention is the only code that prunes, and it is not driven from
  here.
- **Turn off ledger durability.** The gate is consulted before a transaction opens and never
  changes `synchronous_commit`, `full_page_writes` or `wal_level`.
- **Show `unavailable` as `0`.** An unknown denominator yields `unknown`, which admits writes and
  is displayed as *not configured*, not as a comfortable percentage.

## 6. Honest scope note on the test method

Forcing a real filesystem to 95 % inside a unit test would fill the machine running the suite, and
would then be measuring the test host rather than the Center. The refusal **decision** is therefore
driven through the same function production uses, with the gate returning the emergency class, and
every assertion is about what the ingest paths **do**: no row written, no ACK, no ledger append.

What this does **not** prove, and is left to the external, non-blocking gate: that the Center
process, with a real volume filling under it, reaches the emergency rung at the right moment and
that the alarm surfaces. That belongs with the production-host acceptance items in §6 of the Owner
decision, not with the code-merge gate.