# UM-127 17 — E2 disk-pressure amendment

- Status: **AMENDMENT to the disk-pressure ladder in contract 05** (the 70/80/90/95 rungs),
  authorised by the Owner decision of 2026-12-03 (`OWNER DECISION — UM-E FINAL THREE-GATE
  CLOSURE` §3, "Owner Decision B"). It replaces three **destructive** rung behaviours with
  non-destructive protection. It changes no wire value, header, signing string, enum, cap, error
  code, retention window, quota, cadence or capacity budget.
- Supersedes: the rung behaviours `degrade_granularity` (80 %), `stop_client_summaries` (90 %) and
  `emergency_latest_only` (95 %) as previously specified, and the `UM_CENTER_VOLUME_TOTAL_BYTES`
  denominator they were computed from.
- Implementation: `um/internal/store/disk_space.go` (measurement, hysteresis, policy),
  `um/internal/store/disk_space_unix.go`, `um/internal/store/disk_space_windows.go`,
  `um/internal/store/disk_pressure.go` (admission points),
  `um/internal/management/disk_pressure.go` (the reported decision),
  `um/cmd/um-center/main.go` (startup gate and maintenance cadence).
- Evidence: §10 below. Every claim in this document is a test that runs in CI.

## 1. What the old ladder did, and why it was rejected

| rung | old behaviour | what it destroyed |
| --- | --- | --- |
| 80 % | `degrade_granularity` — coarsen stored metric rollups to 5 minutes | precision that had already been collected and stored |
| 90 % | `stop_client_summaries` — stop producing client summaries | a product surface, silently |
| 95 % | `emergency_latest_only` — keep only latest-state data | all history for every series |

Two things were wrong with this, and they compound.

**It destroyed data the contract says must be kept.** The retention window is 30 days active,
then an archive tail to T+30d. A rung that discards history at 95 % deletes records that have not
expired, which is precisely the guarantee an operator relies on when they size a volume against
the published capacity budget. "Your data is kept for 30 days" and "your data is kept for 30 days
unless the disk is 95 % full" are different products.

**The loss was invisible.** A rollup that was coarsened looks exactly like data that was always
coarse. A series that was reduced to its latest value looks exactly like a series with one point.
Nothing in the data says "this was truncated under pressure", so an operator investigating an
incident weeks later cannot tell whether they are looking at a quiet period or a deleted one. A
lossy degradation that leaves no trace is worse than an outage, because an outage is noticed.

A third problem was found while implementing the replacement: **the ladder was not wired to
anything**. The three flags were computed into a struct that no serving path read, so the rungs
protected nothing at all. That is fixed in the same change (§6).

## 2. The replacement ladder

Every behaviour below is a **pause**, a **limit** or a **refusal**. None of them modifies,
coarsens, truncates or deletes a record that has not already expired.

### 70 % — warning

- Raise `disk_warning`.
- Report the measured used percentage, the available bytes, the **binding volume** (the fullest
  filesystem among the configured paths) and its configured paths.
- Report a capacity trend and the projected risk, so the operator can plan rather than react.

Nothing is paused and nothing is refused.

### 80 % — degrade

- Run retention that is **already due**, promptly, instead of waiting for the hourly tick (§7).
- Pause optional **large historical reads** (`QueryTrafficHistory`) and the payload-byte estimate
  in `CapacityStatsExtended`. Both are reported as **paused**, never as an empty result: an empty
  page states "no traffic was recorded", which is a false claim about the data.
- Pause the **optional periodic housekeeping** — the auth-state sweep (`RunOptionalAuthCleanup`:
  expired pre-auth challenges, sessions past their absolute expiry, TOTP counters older than
  180 days). Every row it removes is already rejected on read, so deferring it delays reclamation
  and changes nothing about what is valid. It is the only hourly job that can wait: retention is
  the opposite instruction, and partition creation is not optional.
- **Keep** creating the partitions ingest needs — partition creation is bounded, small, and
  refusing it would convert disk pressure into an ingest failure one month later.
- Do **not** change the collection cadence. A node's cadence is a contract value; changing it
  under pressure would silently change the meaning of every stored series.
- Do **not** delete unexpired history.

### 90 % — stop

- **Background work**: this build has no rebuildable derived dataset — every summary the product
  shows is computed on read from the raw rows, and `traffic_observation_buckets` is written at
  ingest, not rebuilt — so there is nothing here to pause beyond the 80 % housekeeping pause. An
  earlier revision carried a `pause_derived_work` flag for it; the flag had no reader and was
  removed rather than left as a claim the System page would make and the code would not honour.
  If a derived dataset is ever added, it must ship with its reader in the same change.
- Limit **new nodes** (`CreateEnrollToken`, `Enroll`) and **archive overlap** (`ArchiveEvent`).
  A node is a permanent data stream; an archive extends the window an event's payload must be
  kept. Both are capacity commitments the Center must stop making.
- Do **not** delete original retained data.
- Show **degraded mode** explicitly. A limited Center must never look like a healthy one.

### 95 % — emergency

- **Refuse ingest**, retryably, **before any transaction opens**. Nothing is written, no
  high-water advances, no security fact is appended.
- Do **not** falsely ACK: the refusal is an error, not an accepted-with-loss.
- Do **not** silently discard: the report stays in the node's durable spool.
- Legal duplicate requests keep behaving exactly as the existing contract says.
- The agent's durable spool continues to work within its bound; the refusal message reports the
  spool capacity, the observed rate and the projected days until exhaustion **when those can be
  measured**, and says `unknown` with a reason when they cannot (§5).
- **Never** trade durability for space: the security ledger and the revoke path keep their
  reserved space. Ingest is refused *before* the ledger is touched, so pressure can never starve
  the authority that revoking a compromised node depends on.

### No new product surface

The old 90 % rung stopped producing "client summaries". This product has no client-summary
feature. The amendment therefore **does not add one** in order to have something to pause: a
degradation test that requires inventing a feature is a test of the feature, not of the
degradation.

## 3. Measurement

The used side is a **real filesystem measurement**, not a database statistic.

| platform | primitive | figure used |
| --- | --- | --- |
| Unix (linux, darwin) | `syscall.Statfs` | `Bavail` |
| Windows | `GetDiskFreeSpaceEx` + `GetVolumePathName` | `freeBytesAvailableToCaller` |

`Bavail` rather than `Bfree` on Unix: `Bfree` includes the blocks reserved for root, which the
Center's own role cannot write. Reporting them as available would promise space the writer will
not get.

`freeBytesAvailableToCaller` rather than `freeBytes`: the latter is the volume total, not the
free figure.

**Why `pg_database_size` is not the numerator.** The database's bytes say nothing about the WAL,
the security ledger, the backup target or the maintenance workspace, all of which share the
volume and none of which `pg_database_size` counts. A Center reporting
`pg_database_size / configured_total` can display a comfortable percentage on a filesystem that is
about to fill, and that is exactly the failure mode the ladder exists to prevent.

**The same query was also the System page's size figure, and it is gone from there too.** For a
different reason: `pg_database_size()` stats every file in the database directory, so it is not
bounded. With 26,462 relation files present it took **18 s** on Windows and exceeded the pool's
`statement_timeout`, so the page reported an error instead of a number — and it gets slower as the
product stores more telemetry, which is exactly when the page matters. The health projection now
sums `pg_total_relation_size` over the catalogue's tables (with their indexes and TOAST, leaves
counted individually and partitioned parents contributing nothing), which costs a few hundred
stats regardless of row count. The system catalog is included, because `pg_database_size` includes
it: measured **40,820,736** against **39,982,771** bytes, i.e. 2 % higher and in the safe
direction. A number whose scope is not stated is the defect this section is about, so the field is
documented as relation storage with WAL excluded from both figures.

**Why the denominator is no longer configured.** `UM_CENTER_VOLUME_TOTAL_BYTES` is removed. A
configured constant is a guess about the deployment, and a wrong guess fails in both directions:
too small and the Center refuses traffic it could serve, too large and it never refuses.

**Volume deduplication.** Paths are resolved to a volume identity (`Stat_t.Dev` on Unix,
`GetVolumePathName` on Windows). Several paths on one filesystem produce **one** volume with the
total recorded **once**. Summing them would give the volume twice its capacity and halve the
reported pressure — the direction of error that lets a disk fill while the dashboard looks
comfortable.

**Bounded sampling.** The monitor samples on an interval (default 30 s,
`UM_CENTER_DISK_SAMPLE_SECONDS`), never per ingest. `statfs` is cheap, but one syscall per write
on the hottest path in the product is still a cost, and it would make the gate's answer depend on
the caller's timing rather than on the volume. The gate reads the most recent sample.

**Unmeasurable is a state, not a zero.** When no configured path can be measured the decision is
`unknown`:

- `measured = false`, `used_percent = 0` — and the flag is what says the percentage is not a
  reading;
- `alarm = disk_pressure_unmeasured`, so it reaches the operator instead of being silent;
- the **controlled protection state**: due retention, the read pause and the housekeeping pause
  are all **on**, and degraded mode is shown;
- ingest is **not** refused. An unmeasurable volume is a reason to stop spending the volume, not
  a reason to stop serving. Turning a missing measurement into an outage would make a
  configuration defect indistinguishable from a full disk.

**A PARTIAL measurement is not a measurement.** If one configured path cannot be read, the ladder
is not evaluated on the paths that answered: the one that failed may be the fullest volume in the
deployment, and reporting `normal` from the others is the same comfortable-percentage failure as
the `pg_database_size` ratio, one step further in. The effective class is therefore `unknown`,
with two qualifications that keep it honest in both directions:

- the measured volumes' percentage, rung and binding volume are still reported, so the operator
  sees the evidence that does exist;
- the **refusals** the measured volumes had already earned (`limit_new_nodes`, `limit_archive`,
  `refuse_ingest`) are still applied. `unknown` pauses more optional work than `degrade` does,
  but it does not limit or refuse anything, so treating it as a replacement would make an
  incomplete measurement strictly *less* protective than a complete one.

**A path that does not exist yet is not a failure.** A backup directory before the first backup,
or a work directory before the first archive, is measured through its nearest existing ancestor:
the question is about a filesystem, not a directory, and `statfs` on the ancestor answers it for
the volume the path will be created on. Without this, every fresh deployment would sit in the
controlled state because one configured path had not been created yet — which would train
operators to ignore the alarm that matters.

## 4. Hysteresis and recovery

A volume oscillating around 80 % must not flip the Center's behaviour on every sample.

- **Escalation is immediate** at the boundary. Waiting an extra band before acting means writing
  into a volume that is already at the rung.
- **De-escalation requires clearing the current rung by the hysteresis band** (default 3
  percentage points). A Center at 95 % returns to `stop` at 92 %, not at 94 %.
- **The band is anchored on the last COMPLETE measurement, not on the reported class.** An
  incomplete measurement deliberately reports the controlled `unknown` state, and
  `thresholdForClass(unknown)` is 0, so anchoring the band on the reported class made the release
  threshold `0 − 3` — negative, i.e. "release at any usage". One unreadable probe then dropped a
  90 % refusal at 88 % usage and cleared `limit_new_nodes`, inside the very band that exists to
  prevent it. `DiskSpaceMonitor.anchor` is a separate field that only a complete measurement may
  move, so an inconclusive sample can no longer widen the band the next sample is judged against.
  Found in the UM-G1-A review and fixed here; pinned by
  `TestProbeBlipDoesNotWidenTheHysteresisBand` and
  `TestAnchorOnlyMovesOnCompleteMeasurements`.

The band is a field of `PressureThresholds`, so it is testable and visible rather than a magic
constant inside a comparison.

## 5. Spool reporting at 95 %

A refusal that does not say what it means for the node's spool leaves the operator to discover
the answer at the moment the spool runs out.

`SpoolEstimate` reports free bytes on the binding volume, the observed bytes/day and the projected
days until exhaustion. It is **`unknown` with a reason** when either input is unavailable — an
unmeasured volume, or no measured ingest rate. A fabricated duration is worse than none: an
operator planning around a number that was invented stops planning.

In this build the rate is the input that is always missing: the store never sees the request body,
and accepted bytes are not recorded anywhere, so the refusal states the free bytes on the binding
volume and says the duration is not projected — with the reason, and with the advice to size the
spool from the free bytes and the node's own report cadence. That is a deliberate `unknown`, not
an unimplemented report.

## 6. Enforcement points

| point | rung | effect |
| --- | --- | --- |
| `ApplyIngest` | 95 % | refuse before the transaction opens |
| `ApplyTransport` | 95 % | refuse before the transaction opens |
| `CreateEnrollToken` | 90 % | refuse; no token row written |
| `Enroll` | 90 % | refuse; the token is **not** consumed |
| `ArchiveEvent` | 90 % | refuse; the event stays `active` |
| `QueryTrafficHistory` | 80 % | `ErrPressurePaused`, never an empty page |
| `CapacityStatsExtended` | 80 % | payload-byte scan skipped, `BytesUnavailable = true`; catalogue counts still returned |
| `RunOptionalAuthCleanup` | 80 % | the auth-state housekeeping sweep is skipped and logged; expired rows are still rejected on read |
| maintenance loop | 80 % | due retention runs on a 5-minute floor instead of hourly |

The catalogue counts in `CapacityStatsExtended` deliberately keep working at every rung: an
operator who cannot see the shape of the deployment while the disk is filling is being asked to
act blind.

## 7. Retention under pressure

"Run due retention" means: run the sweep that prunes what the contract says has **already
expired**, sooner. It does not mean:

- delete records that have not expired;
- shorten the 30-day active window or the T+30d archive tail;
- raise the retention quota;
- prune more classes than the sweep already prunes.

The 5-minute floor exists because running the sweep on every tick would turn a full disk into a
busy loop of delete transactions competing with the writes still being admitted.

## 8. Deployment

```
UM_CENTER_DISK_PATHS=/var/lib/postgresql/17/main,/var/lib/um/ledger,/var/backups/um,/var/lib/um/work
UM_CENTER_DISK_SAMPLE_SECONDS=30
```

`UM_CENTER_DISK_PATHS` is the comma-separated list of paths whose volume the Center must protect.
It should name the PostgreSQL data directory, the WAL directory, the security ledger, the backup
target and the maintenance workspace. Paths on the same filesystem are deduplicated; paths on
different filesystems are all measured and the fullest one decides.

**A Center with no configured paths does not start.** The previous behaviour — log a warning and
serve anyway — is exactly the silent failure this amendment removes. The refusal names the
missing setting and the reason.

`UM_CENTER_ALLOW_UNPROTECTED_DISK=1` is the explicit opt-out. It exists for the SQLite
compatibility path and for process-level tests. It logs `DISK PRESSURE UNPROTECTED` at startup and
the System page reports `unknown` — the opt-out is not a claim of health.

## 9. What this amendment does not change

- The 70/80/90/95 **numbers**. Only the behaviour at each rung changed.
- The retention windows, quotas, caps, cadences, `Policy-B` overlap rule or capacity budgets.
  The 32 GiB active / 64 GiB active+archive budgets stand (see the E1 capacity gate).
- The security ledger's durability, its fsync-before-commit ordering, or its reserved space.
- Any wire value, header, signing string, enum or error code.

## 10. Evidence

| test | claim |
| --- | --- |
| `TestMonitorLadderAndHysteresis` | escalation at the boundary; de-escalation only past the band |
| `TestMonitorDeduplicatesOneVolume` | two paths on one filesystem are counted once |
| `TestMonitorUsesTheFullestVolume` | the fullest volume decides, and is named |
| `TestMonitorUnmeasurableIsControlledNotHealthy` | `unknown` pauses optional work, shows degraded mode, refuses nothing |
| `TestRealFilesystemMeasurement` | the **production** probe measures a real directory; one filesystem → one id |
| `TestSpoolEstimateOnlyReportsWhatItCanProve` | a duration is reported only when both inputs are measured |
| `TestPolicyForClassIsTheOnlyMapping` | ingest refused only at 95 %; enrolment/archive limited only from 90 % |
| `TestStopRungRefusesNewStreams` | token, enrolment and archive refused at 90 %; ingest still accepted; no partial state |
| `TestDegradeRungPausesHistoricalReadsAndKeepsTheCounts` | history paused at 80 %; byte estimate flagged; counts still served |
| `TestDegradeRungDefersTheOptionalAuthSweep` | the 80 % housekeeping pause has a reader: the sweep runs at `normal` and is skipped at `degrade`, and ingest still works |
| `TestPartialMeasurementIsNeverHealthy` | one unreadable path is `unknown`, not the rung the other paths would suggest |
| `TestPartialMeasurementKeepsTheMeasuredRefusal` | an incomplete measurement never removes a refusal the measured volumes had earned |
| `TestProbeBlipDoesNotWidenTheHysteresisBand` | **regression:** a single incomplete sample must not release a 90 % refusal at 88 % usage; the rung and `limit_new_nodes` must match the run with no blip |
| `TestAnchorOnlyMovesOnCompleteMeasurements` | the hysteresis anchor moves only on a complete measurement, never on the controlled `unknown` state |
| `TestMissingPathIsMeasuredThroughItsAncestor` | a not-yet-created path is measured on its volume, not reported as a failure |
| `TestDegradeRungStillRunsDueRetention` | due rows pruned, unexpired rows kept |
| `TestIngestRefusedAtTheEmergencyRung` | refusal before the transaction; no row, no high-water, no ACK |
| `TestEmergencyRefusalAppendsNothingToTheLedger` | the refusal never touches the security ledger |
| `TestPressureRefusalIsRetryableNotPermanent` | the same report is accepted unchanged once pressure clears |
| `TestLowerRungsDoNotRefuse` | 70/80/90 % do not refuse ingest |
| `TestNoRungReducesPrecisionOrDeletesData` | no rung advertises granularity, latest-only, drop, truncate or purge |
| `TestVocabularyMatchesTheStore` | the reported and enforced class vocabularies are identical |
| `TestThresholdsMatchTheStoreDefaults` | the monitor and the page use the same numbers |
| `TestCenterRefusesToStartWithoutDiskMeasurement` | the binary exits without binding a listener |
| `TestUnprotectedOptOutIsLoud` | the escape hatch is explicit and logged. It starts the binary on a database it CAN open, waits for `DISK PRESSURE UNPROTECTED`, and kills it — the previous revision pointed at an unreachable DSN, so the process died before the disk decision and the gate reported SKIP, which is a gate that cannot fail |
