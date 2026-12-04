# UM-G1-A Stage 0 — UM-E closing archive and capacity gate status

Status: **ARCHIVE RECORD.** This page closes UM-E's Stage 0 obligation for UM-G1-A: it records
what was actually merged, what the independent review found and what was done about it, and the
exact state of the capacity gate — including the parts that are **not** closed.

Baseline: `main = a03d36aba8f9503956d29fa6acb08b497c483d9c`.
Branch under review: `codex/um-g1a-config-engine` (this document is its first commit's payload).

---

## 1. Merge evidence (re-verified against the remote, not recalled)

| Fact | Value | How verified |
| --- | --- | --- |
| `main` HEAD | `a03d36aba8f9503956d29fa6acb08b497c483d9c` | `git rev-parse origin/main` after `git fetch` |
| Merge commit parents | `d73086b8417cb64a3276b83fa93996f9384500b` + `b3873af09510089c11dbd9d1b40a3022cbe7f479` | `git rev-list --parents -n 1 a03d36ab` |
| Merge tree vs reviewed head tree | identical: both `06af869e4439aaa4548f5bea8e6b20835e3de294` | `git rev-parse a03d36ab^{tree} b3873af0^{tree}` |
| PR #140 | `MERGED` at `2026-12-04T11:13:10Z`, head `b3873af0` | `gh pr view 140 --json …` |
| PR #141 | `MERGED`, `d73086b8` | earlier verification in this session |
| Exact-main check runs | **37 check runs, all `success`, zero other conclusions** | `gh api …/commits/a03d36ab/check-runs` then grouped by conclusion |
| Exact-main workflow runs | 9 push runs on `a03d36ab`, all `success` | `gh api …/actions/runs?head_sha=a03d36ab` |

The tree equality is the load-bearing line: the reviewed commit's tree is byte-identical to the
merged tree, so the merge introduced no change of its own. Nothing was reverted and #140 was not
reopened.

## 2. Independent review of the final three-gate change set

**Codex Review was unavailable** (provider usage limit). No quota was purchased. The record is
kept as-is rather than replaced with a claim of review that did not happen.

PR #140 has **zero** formal review records (`gh pr view 140 --json reviews` → `[]`), so an
exact-head independent PASS could not be cited. A single scoped independent code review of the
final three internal gates and their supporting change set was therefore performed here, bounded
to E6.1 (privilege boundary), E2 (disk pressure) and E1 (capacity), plus the two guard rails that
carry them (`pg_grants.go` re-apply, `databaseStorageBytes`).

### 2.1 Finding — MEDIUM, fixed

**A single incomplete disk sample could release a 90 % refusal at 88 % usage.**

`DiskSpaceMonitor` used its reported `class` as the anchor for the hysteresis band. But `class`
is not always a rung: an incomplete measurement deliberately reports the controlled `unknown`
state, and `thresholdForClass(unknown)` is `0`. The release threshold therefore became
`0 − hysteresis` — negative — so the *next* sample released at any usage:

```
92 %  complete      -> stop_summaries   limit_new_nodes = true
92 %  one path fails-> unknown          limit_new_nodes = true   (Policy floor, correct)
88 %  blip clears   -> degrade          limit_new_nodes = false  <-- band bypassed
88 %  no blip       -> stop_summaries   limit_new_nodes = true
```

The same volume usage produced two different rungs depending only on whether an unrelated probe
had failed in between. This contradicts the amendment's own §4 (the band exists so an oscillation
around a boundary cannot flip the behaviour) and its §3 ("an incomplete measurement can never be
LESS protective than a complete one") — the incomplete sample was strictly *less* protective here.

Reproduced through the public `Sample()` path with a probe that fails for one of two real
directories, then fixed by separating the two responsibilities: `anchor` is the last rung a
**complete** measurement justified and is the only thing the band is measured against; `class`
remains the reported state, including the controlled `unknown`.

- `um/internal/store/disk_space.go`: new `anchor` field; `advanceLockedFrom(snap, anchor)`;
  `advanceLocked` kept as a thin wrapper for the tests that drive the ladder directly.
- `um/internal/store/disk_space_test.go`: `TestProbeBlipDoesNotWidenTheHysteresisBand` (both
  arms: with and without the blip, asserting rung **and** `limit_new_nodes`),
  `TestAnchorOnlyMovesOnCompleteMeasurements` (the invariant, so a refactor cannot restore the
  old behaviour while the behavioural test still passes by ordering coincidence).
- `docs/um/um-127/17-e2-disk-pressure-amendment.md` §4 and `um/docs/um-e/acceptance-matrix.md`
  E2 DECISION LADDER row now state the anchor rule and the defect it replaced.

Verified after the fix: the full disk-pressure suite (`TestMonitor*`, `TestPolicyForClass*`,
`TestPartial*`, `TestStopRung*`, `TestDegrade*`, `TestLowerRungs*`, `TestRealFilesystem*`,
`TestMissingPath*`) passes, and `go test ./internal/store -short`, `./internal/management`,
`./internal/web` are green.

### 2.2 Examined and NOT changed — deliberate design, documented

**Total measurement loss does not carry the previous refusals forward**, unlike a partial loss:

```
96 % all paths healthy -> emergency        refuse_ingest = true
96 % one path fails    -> unknown          refuse_ingest = true   (floor carried)
96 % ALL paths fail    -> unknown          refuse_ingest = false  (nothing carried)
```

This is not an oversight and is left alone. `docs/um/um-127/17-e2-disk-pressure-amendment.md`
§3 states it explicitly: *"ingest is **not** refused. An unmeasurable volume is a reason to stop
spending the volume, not a reason to stop serving. Turning a missing measurement into an outage
would make a configuration defect indistinguishable from a full disk."* A total loss also removes
the measured evidence a floor could be taken from, so carrying it forward would require retaining
a stale rung indefinitely. The protection that *is* retained at total loss — due retention, the
read pause, the housekeeping pause, degraded mode, and the `disk_pressure_unmeasured` alarm — is
asserted by `TestMonitorUnmeasurableIsControlledNotHealthy`.

### 2.3 Findings confirmed sound

- **`REVOKE` re-apply is owner-scoped, and the fail-closed sweep still runs.** `applyGrantMatrix`
  resolves `pg_has_role(c.relowner,'USAGE')` per relation and renders only the owned subset
  (`grantMatrixSQLFor`); an empty subset logs the reason and falls through to the TRUNCATE sweep,
  which is per-owned-relation and therefore does not depend on the classified subset at all. A
  classified table that does not exist is a hard error, not a skip. A failure at statement 0 with
  `42501` is the documented steady state; a failure after N > 0 statements fails the start.
- **The `ALTER DEFAULT PRIVILEGES ... REVOKE ALL ON TABLES` deny is what makes "a new table holds
  no privilege until classified" true**, and `roles.sql` still issues it for both serving roles.
  The claim in `pg.go` therefore rests on a live mechanism rather than on assumption.
- **`databaseStorageBytes` is the bounded catalogue substitute**, verified at 40,804,352 B against
  `pg_database_size`'s 39,966,387 B (+2.9 %, the safe direction), and it no longer lets
  `CapacityStatsExtended` report a timeout as `0` bytes.
- **`retention_runs` privileges are correct on both axes**: `runtime SELECT,INSERT` /
  `security SELECT,INSERT,DELETE`, matching the `s.sec()` move.

## 3. The capacity gate: what it actually says

**The 30 s full-fleet configuration FAILS.** Recorded exactly this way everywhere below, without
softening:

| Basis | 30-day projection | Against budget | Verdict |
| --- | --- | --- | --- |
| 32 GiB active, 150 nodes @ **30 s** | **37.478 GiB** (117 %) | exceeds by 5.48 GiB | **FAIL** |
| 64 GiB active+archive, 150 nodes @ **30 s** | **74.956 GiB** (117 %) | exceeds by 10.96 GiB | **FAIL** |
| 32 GiB active, 150 nodes @ **60 s** | 25.73 GiB (80 %) | 20 % headroom | fits |
| 64 GiB active+archive, 150 nodes @ **60 s** | 51.47 GiB (80 %) | 20 % headroom | fits |
| 160 GiB host total @ 30 s | 160.1 GiB | does not fit at all | **FAIL** |

The 60 s rows are **derived from the measured per-row cost**, not measured end-to-end. The
measurement seeded **10 days**, not 30; the 30-day figure is the 10-day figure scaled by `3`.
That is a projection from measurement, and it is **not** a 30-day empirical run.

- **MEASURED is not PASS.** The gate is `FAIL`, and the measurement is only the evidence for it.
- **The original conditional merge gate is not retroactively satisfied.** It was not met; it is
  recorded as not met.
- **≈80 of 150 nodes** is the largest population that fits a 32 GiB active budget at 30 s, or a
  160 GiB host needs **≈192 GiB** for a fleet-wide 30 s cadence.
- Future production candidates take the **60 s default**.

## 4. The four named capacity capabilities — audited, three absent

This is the part of the gate that remains open. Each item was checked against source, not against
a claim.

| Capability | State | Evidence |
| --- | --- | --- |
| **Cadence-aware capacity accounting** | **ABSENT** | `ActiveOnlyPlanningPayloadBytes = 32 GiB` and `CombinedPlanningPayloadBytes = 64 GiB` are unconditional constants (`b2_lifecycle.go:52-53`). `overlapBudgetBasisBytes()` returns the constant unless a test override is set; nothing derives a budget from a node's `cadence_seconds`. The only appearance of a cadence in the capacity path is inside `_test.go` measurement harnesses. |
| **Mixed-cadence admission** | **ABSENT** | No code relates a requested `cadence_seconds` to the remaining budget. `UpdateNodeConfig` accepts 30–300 s with no capacity input. A fleet mixing 30 s and 60 s nodes is admitted with no accounting at all. |
| **Archive-overlap accounting** | **PRESENT** | `ComputeOverlapBudget(activeOnlyPlanBytes, activeStoredBytes, archivedStoredBytes, candidateBytes)`, applied in `ArchiveEvent` before the state change, returning `QuotaError{kind:"retention_overlap"}` on excess. Basis is the fixed 32 GiB constant (see the first row). |
| **Capacity warning** | **PRESENT** | `RaiseCapacityAlarm` is set at the 70 % and `unknown` rungs and surfaced as the `disk_pressure` block plus a per-rung alarm code; `disk_pressure_unmeasured` covers the unmeasurable state. |

**What the absence means, stated plainly.** The overlap guard compares stored bytes against
32 GiB. The E1 measurement says a 30 s fleet reaches 37.478 GiB at 150 nodes. The guard therefore
admits a configuration the product's own measurement proves will exceed the budget, because it
never sees the cadence that makes it exceed. The measurement and the enforcement disagree, and
the enforcement is the one that runs.

These three absences are recorded as **internal gates that must close before Final Release**:

1. `G1A-C1` — capacity accounting must be a function of the admitted cadence, not a constant.
2. `G1A-C2` — admission must account for a mixed-cadence fleet (a 30 s node costs 2× a 60 s node
   per unit time; admitting one must consume budget proportionally).
3. `G1A-C3` — the overlap guard must consume (1), so it cannot admit what the measurement forbids.

Deliberately **not** attempted in this round, per the Owner's boundary: no database budget change,
no cadence change, no re-run of the large capacity experiment. Naming the gap is the deliverable
here; closing it is a scoped follow-up with its own GO.

## 5. What this archive does NOT claim

- It does not claim UM-E is production-qualified. `PRODUCTION HOLD` and `R1 HOLD` stand,
  `singbox_api` remains `DISABLED`, `P1-10` remains `FAIL / NOT PROVEN`, UM-F remains `DEFERRED`.
- It does not claim the capacity gate passed under any reading.
- It does not claim a 30-day empirical measurement exists.
- It does not claim #127 can be closed.
- It does not claim the review that found §2.1 was exhaustive; it was scoped to the three gates
  and their support, as the Owner's §2 bound required, and no unbounded whole-repository review
  loop was run.