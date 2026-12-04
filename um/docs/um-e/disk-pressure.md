# E2 — disk pressure: what the ladder CHANGES

**Status: CLOSED (E2 amendment, 2026-12-03).** The ladder is measured from the filesystem and
wired to four real call paths. The 80 % and 90 % rungs are no longer an open deviation — they were
**replaced**, not deferred.

The normative specification is
[`docs/um/um-127/17-e2-disk-pressure-amendment.md`](../../../docs/um/um-127/17-e2-disk-pressure-amendment.md).
This page is the engineering history: why the previous ladder was rejected, and what replaced it.

## 1. What was wrong with the previous ladder

Two independent defects, and they compounded.

**It was destructive.** The rungs were `degrade_granularity` (80 %), `stop_client_summaries`
(90 %) and `emergency_latest_only` (95 %). All three lose information that had already been
collected and that the retention contract says must be kept for its full window. A rollup that was
coarsened looks exactly like data that was always coarse, so the loss left no trace: an operator
investigating an incident weeks later could not tell a quiet period from a deleted one.

**It was not wired to anything.** The three flags were computed into a struct that no serving path
read. A percentage that only decorates a dashboard is not an enforcement.

## 2. What replaced it

| rung | behaviour |
| --- | --- |
| 70 % | warn, report the measured percentage, the available bytes and the **binding volume** |
| 80 % | run retention that is **already due**; pause optional large historical reads and the payload-byte estimate; pause the optional auth-state housekeeping sweep; keep creating partitions |
| 90 % | refuse new nodes and archiving; show degraded mode. This build has **no rebuildable derived dataset** to pause — see §2.1 |
| 95 % | refuse ingest, retryably, **before any transaction opens** |

Every behaviour is a pause, a limit or a refusal. None modifies, coarsens, truncates or deletes a
record that has not already expired. The three destructive flags no longer exist as fields, and
`TestNoRungReducesPrecisionOrDeletesData` fails if one is reintroduced under any name.

### 2.1 Every flag has a reader

An independent review of the first implementation found two flags that nothing consulted:
`pause_heavy_maintenance` (80 %) and `pause_derived_work` (90 %). A policy that describes
enforcement the code never performs is the same defect as the original ladder, in a quieter
costume.

- `PauseHeavyMaintenance` is now enforced by `Store.RunOptionalAuthCleanup`, which the maintenance
  loop calls **instead of** `CleanupAuthState`. The check is the call, so the loop cannot forget
  it, and `TestDegradeRungDefersTheOptionalAuthSweep` fails if the flag stops being read.
- `PauseDerivedWork` was **removed**. This product has no rebuildable derived dataset: every
  summary it shows is computed on read from the raw rows, and the traffic buckets are written at
  ingest. Inventing a dataset in order to have something to pause would be a test of the invented
  feature, not of the degradation. If one is added later, it ships with its reader in the same
  change.

A partial measurement is also no longer allowed to look healthy: if one configured path cannot be
read, the effective class is `unknown` (the path that failed may be the fullest volume), while the
measured percentage and any refusal the measured volumes had already earned are still reported and
still applied. A path that does not exist yet is measured through its nearest existing ancestor —
the question is about a filesystem, not a directory — so a fresh deployment does not sit in the
controlled state because a backup directory has not been created.

### Why refusal, and not "latest-only"

The contract words the 95 % rung as *"only latest-state data is retained"*. Implementing that
literally means **discarding** everything else. Refusal is the safe reading of the same intent:

| Property | Refusal | "Latest-only" |
| --- | --- | --- |
| Data loss | none — the node still holds the report in its spool | the discarded reports are gone |
| Does the node get a false ACK? | no — it gets an error | it would get an ACK for data that was dropped |
| Is the decision reversible? | yes — the next attempt is judged on then-current pressure | no |
| Does it protect the volume? | yes — nothing more is written | yes |

### What the refusal is proven NOT to do

Each of these is a test, not a promise:

| Guarantee | Test |
| --- | --- |
| No false ACK | `TestIngestRefusedAtTheEmergencyRung`, `TestTransportAlsoRefusedAtTheEmergencyRung` |
| Nothing written to the database | same, asserted by row count and high-water |
| Nothing appended to the security ledger (durability is not traded for space) | `TestEmergencyRefusalAppendsNothingToTheLedger` |
| Only the emergency rung refuses ingest | `TestLowerRungsDoNotRefuse` |
| `unknown` pauses optional work but refuses nothing | `TestMonitorUnmeasurableIsControlledNotHealthy` |
| No source configured means no refusal | `TestNoGateMeansNoRefusal` |
| The reported and enforced vocabularies cannot drift apart silently | `TestVocabularyMatchesTheStore` |
| The refusal is retryable, not a validation failure | `TestIngestRefusedErrorIsNotAValidationFailure` |
| A refused report is accepted unchanged once pressure clears | `TestPressureRefusalIsRetryableNotPermanent` |

## 3. How the Center arms the decision

`cmd/um-center/main.go` builds a `store.DiskSpaceMonitor` over the configured paths and installs
`monitor.Policy` as the store's decision source **before any listener binds**:

```
UM_CENTER_DISK_PATHS=/var/lib/postgresql/17/main,/var/lib/um/ledger,/var/backups/um,/var/lib/um/work
UM_CENTER_DISK_SAMPLE_SECONDS=30
```

The measurement is the filesystem (`statfs` `Bavail` / `GetDiskFreeSpaceEx`
`freeBytesAvailableToCaller`), deduplicated by volume, sampled on a bounded interval. It is **not**
`pg_database_size` over a configured constant: that ratio ignored the WAL, the ledger, the backup
target and the maintenance workspace, all of which share the volume.

**With no configured path the Center refuses to start.** The previous behaviour — log
`gate NOT armed` and serve anyway — was a production Center running with the ladder unenforced and
one line of evidence in a log nobody reads until the volume is full.
`UM_CENTER_ALLOW_UNPROTECTED_DISK=1` is the explicit, loudly logged opt-out used by the SQLite
compatibility path and the process-level tests.

## 4. What the ladder must never do, and does not

- **Silently discard.** Nothing is deleted, truncated or rewritten under pressure.
- **Issue a false ACK.** A refused write returns an error.
- **Delete protected history.** Retention is the only code that prunes; pressure can only make it
  run the expiry that is **already due**, sooner.
- **Change the collection cadence.** A node's cadence is a contract value.
- **Turn off ledger durability.** The gate is consulted before a transaction opens and never
  changes `synchronous_commit`, `full_page_writes` or `wal_level`.
- **Show an unmeasured volume as `0 %`.** It reports `unknown` with an alarm, pauses optional work
  and shows degraded mode.

## 5. Honest scope note on the test method

The rungs are driven through the same function production installs, not by filling a real disk:
forcing a filesystem to 95 % inside a test suite would damage the machine running it, and a test
that could only run on a doomed host would never run at all. What is asserted is therefore not
"the monitor returns emergency" (that is the ladder's own unit test) but "the ingest, enrolment,
archive and read paths, given that verdict, write nothing, advance nothing, ACK nothing and append
nothing to the ledger". The measurement primitive itself is separately exercised against a real
filesystem by `TestRealFilesystemMeasurement`, which is the part a fake probe cannot cover.

What this still does **not** prove, and what remains external: that a Center on a real host, with a
real volume filling under it, crosses each rung at the right moment and surfaces the alarm to an
operator. That belongs with the production-host acceptance items, not with the code-merge gate.
