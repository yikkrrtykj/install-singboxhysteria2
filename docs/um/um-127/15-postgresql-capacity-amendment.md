# UM-127 15 — PostgreSQL capacity amendment (2026-12-03)

- Record date: **2026-12-03** (Europe/Istanbul).
- Decision source: **formal Owner decision of 2026-12-03**, "Owner Decision A —
  capacity strategy formally adjusted", issued against `main` `51ceef37`
  (merge of PR #139) and implementation PR #140.
- Status: **APPROVED** — the planning basis for the PostgreSQL Center is
  re-based. This is a **pure capacity/planning amendment**.
- Scope limits, binding: this amendment **does not** change the rev-5 / rev-6 /
  rev-7 wire protocols, **does not** change retention periods, **does not**
  change security semantics, **does not** change data semantics, **does not**
  change node or event quotas, and is **not** a production authorization and
  **not** a merge authorization.

This document is required by `12-postgresql-owner-decisions.md` §6 rule 3: a
change to an approved planning/quota number must arrive as a **new dated Owner
amendment in this directory**. It is additive. The frozen files it supersedes
(`docs/um/um-a/05-retention-capacity-backup.md`, `docs/um/um-a/03-…`) are **not
edited** — they stay byte-identical per E0.2, and this amendment is the
authoritative override for the PostgreSQL deployment.

## 1. What is superseded, and by exactly what

| Item | Frozen value (unchanged in `05`) | PostgreSQL value (this amendment) |
| --- | --- | --- |
| Active-only planning basis | 5 GiB (`05` §4, L104–112) | **32 GiB** |
| Active+archive combined planning basis | 10 GiB = 2× active (`05` §4.1 overlap quota) | **64 GiB** = 2× active (multiplier unchanged) |
| Overlap multiplier | 2× active-only | **2× active-only** (unchanged) |
| Planning cadence, default | 60 s (`04` rev-7, allowed range 30–300 s) | **60 s** (unchanged value, now an explicit budgeted decision) |
| Planning cadence, event high-frequency | within 30–300 s | **30 s** |
| Legal cadence range | 30–300 s | **30–300 s** (unchanged) |
| Global active nodes | 150 (40 GB policy-B tier) | **150** (unchanged) |
| Active nodes per event | 100 | **100** (unchanged) |
| Active retention | 30 d | **30 d** (unchanged) |
| Archive tail | T+30 d, policy B | **T+30 d, policy B** (unchanged) |
| Security/audit/tombstone retention | 180 d / 180 d | **unchanged** |
| Dedupe windows | 8 d report, 24 h nonce | **unchanged** |

Only the two **planning byte figures** change. The multiplier is unchanged, so
the combined basis follows arithmetically: `2 × 32 GiB = 64 GiB`.

**What is explicitly NOT changed:** retention windows, dedupe windows, audit and
tombstone retention, the node and event quotas, the closed ingest outcomes, the
ledger durability rules, and every wire protocol. A capacity basis is a
*planning* number; it is not a retention rule and it does not relax one.

## 2. Why the basis moves (the measurement it rests on)

The 5 GiB figure was written for the SQLite design, where the whole policy-B
worst case was `≤ 2 × (5–6 GB) ≈ 10–12 GB` including indexes. PostgreSQL stores
the same logical rows at a different physical cost, and that cost was **measured**
in UM-E, not estimated:

| Measurement | Value | Source |
| --- | --- | --- |
| `snapshots` bytes per row (shipped layout) | **1,370.1 B** (payload ≈ 807 B) | `um/docs/um-e/e1-postgresql-capacity.md` |
| Projected `snapshots` at 60 s / 150 nodes / 30 d | **8.27 GiB** | same |
| Projected whole database at 60 s | **8.93 GiB** | same |
| Full 30-day window **stored and measured** at 120 s | **3.68 GiB** `snapshots`, **3.76 GiB** whole DB | `um/internal/store/capacity_full_test.go` |
| Storage layouts tried to close the gap at 60 s | best **5.27 GiB** (still over 5 GiB); `fillfactor=90` worse; TOAST tuning no-op | `um/internal/store/capacity_probe_test.go` |

At the contract's 60 s planning cadence the measured cost is **8.93 GiB**, i.e.
**1.79× the frozen 5 GiB basis**. Two legitimate resolutions existed; the Owner
chose the one that keeps the 60 s product resolution instead of coarsening
monitoring to 120 s:

- **Chosen:** re-base the planning basis to 32 GiB active / 64 GiB combined and
  keep 60 s default (30 s allowed for high-frequency events).
- **Rejected:** forcing the default cadence down to 120 s purely to fit a number
  that was written for a different storage engine.

**This is a design budget, not an achievement.** 32 GiB / 64 GiB says what the
deployment must be sized for. It is **not** evidence that the deployed Center
stays inside it. E1 remains `NOT PASS` until the post-partitioning measurement
in §5 is actually run at the budgeted shape.

## 3. Capacity accounting basis (what the numbers count)

The old table mixed SQLite file size with logical payload. This amendment fixes
one accounting basis so the budget is checkable rather than rhetorical.

**Active basis (32 GiB) counts**, for the Center schema only:

1. Heap + indexes + TOAST of every Center table, measured from the PostgreSQL
   catalog (`pg_total_relation_size` per relation, summed).
2. Rows inside the active retention window (30 d by `collected_at`) for active
   events, **plus** rows still inside an archived event's `T+30 d` tail that
   share the active window. Policy-B overlap is therefore inside the active
   figure, not hidden next to it.
3. Identity/dedupe/high-water tables, audit, ledger **table** rows, and the
   bounded `traffic_observation_buckets` ring.

**Active basis does NOT count** (these are separate, and are counted in the disk
budget in §4): WAL, archive backlog, backup artifacts, temporary/rewrite space,
OS, packages, binaries, and logs.

**Combined basis (64 GiB)** is active **plus** the archived tail retained under
policy B. Because the multiplier is unchanged at 2×, the combined cap is exactly
`2 × 32 GiB`; it is not an independently chosen number.

**Measurement rules** (binding on any E1 claim):

- Per-row cost is measured on the **partitioned** schema, since partitioning
  changes the physical layout (more relations, per-partition indexes). A
  measurement taken before partitioning is **not** a measurement of the shipped
  schema and must be labelled as such.
- A projection is a projection. A figure derived by multiplying a per-row cost by
  a row count is written **"projected"**, never "measured".
- A measurement at one cadence is not a measurement at another. `30 s`, `60 s`
  and `120 s` are three distinct runs; an extrapolation between them is labelled.
- A partial-shape run (e.g. 2 inbounds instead of 8) states the shape it covered
  and does not generalise to the unmeasured shape.

## 4. Physical disk assumption: 40 GB is withdrawn for PostgreSQL

`05` L105–107 budgets the Center onto a **40 GB** disk and concludes policy B
already overflows it (`43 GB > 40 GB`). That arithmetic is SQLite arithmetic and
is **superseded for the PostgreSQL deployment**. The frozen text is untouched;
this is the override.

Disk budget at the amended bases (160 GiB class):

| Item | Budget | Note |
| --- | --- | --- |
| OS + packages + binaries + logs | ≤16 GiB | includes journald/log rotation |
| PostgreSQL data directory (combined basis) | ≤64 GiB | the 64 GiB combined cap |
| WAL + archive backlog + rewrite/temp | ≤24 GiB | bounded by `max_wal_size` + archive retention + one rewrite |
| Backups, 2 local compressed copies | ≤24 GiB | each ≈ 35–45 % of the data directory |
| Free headroom (VACUUM, growth, emergency floor) | ≥32 GiB | VACUUM/rewrite must never run below this |
| **Total** | **≤160 GiB** | |

Consequences, stated plainly:

- **A 120 GiB disk does not satisfy this budget** when two local backup copies
  and the 64 GiB combined basis are both required. It is viable only with a
  reduced local-copy count (one local copy + the off-host copy), which is a
  backup-custody decision, not a capacity decision — see Q-BACKUP/Q-LEDGER.
- The candidate host class recorded by the Owner — **2–4 vCPU, 4–8 GiB RAM,
  120–160 GiB SSD** — is a **candidate**, not a purchase authorization, and the
  SSD must be at the **160 GiB end** for the full budget above.
- The 40 GB assumption and its "~150 nodes" consequence are **not** re-derived
  here. The 150-node quota is retained unchanged; it is no longer justified by a
  40 GB disk, it is a frozen quota.

## 5. Conflict with historical size gates

Three historical numbers now disagree with the amended budget. Each is resolved
explicitly rather than left to be discovered later.

| Historical gate | Where | Conflict | Resolution |
| --- | --- | --- | --- |
| "DB size **> 24 GB** with the retention contract intact" as the SQLite→PostgreSQL migration trigger | `05` §5, L165 | 24 GB is *below* the 32 GiB active basis, so the trigger would fire on a healthy PostgreSQL deployment | **Superseded for the PostgreSQL deployment.** The trigger's purpose was "SQLite can no longer hold the retention contract". PostgreSQL *is* the target, so the trigger has no referent. It stays in the frozen text as the SQLite-era rule and must not be used as a PostgreSQL alarm threshold. |
| "40 GB disk budget" and "policy B → 43 GB > 40 GB" | `05` L105–107, L132–134 | The arithmetic is 3× smaller than the amended combined basis | **Superseded by §4.** The 40 GB figure is not a PostgreSQL sizing input. |
| "DB budget; hard alarm when DB > 80 % of its allocated budget" | `05` §4.1 | The "allocated budget" was 5 GiB active | **Re-pointed**, not removed: the alarm percentage stays 80 %, and the budget it applies to becomes **32 GiB active** for the active figure. The 70/80/90/95 % disk ladder in `05` §4 is unchanged and still applies to the **physical volume**, not to the 32 GiB basis. |

No gate is deleted. Where a frozen number is superseded, the frozen document
keeps its text and this amendment records the override — the same discipline
`11` §4 used for the A/B/C/D/E/F supersession lists.

## 6. What must still be measured before E1 can be called

Amending a constant is **not** an E1 pass. The Owner decision says so directly,
and it is repeated here so no later reader can mistake this document for
evidence. E1 becomes verifiable only when, **on the partitioned schema**, the
following are measured at the budgeted shape and the results are inside the
32/64 GiB bases:

- 150 nodes × 30 s × 30 d and 150 nodes × 60 s × 30 d (two separate runs);
- 2 inbounds **and** 8 inbounds (two separate shapes, not one extrapolated);
- stable-epoch and churn-epoch traffic (both, because churn changes the row
  count, not just the byte width);
- active/archive overlap actually present (policy B tail inside the window);
- indexes, TOAST, MVCC bloat/dead tuples, WAL volume, backup artifact size,
  temporary workspace, OS/logs, and remaining disk headroom;
- with the partition set actually created (a partitioned table with one leaf
  measures differently from twelve leaves).

Until those runs exist, the status is **"basis amended; E1 NOT PASS (not yet
measured at the amended shape)"**. A run that measures only the 120 s shape, or
only 2 inbounds, or a pre-partitioning table, is recorded as a **representative
measurement** with its covered shape named — never as the E1 acceptance.

The previously recorded 0.54 GiB traffic figure is likewise a **1-day
representative measurement at 150 nodes × 2 inbounds × 96 buckets**, with an
explicit 30-day projection. It is **not** an 8-inbound churn acceptance and must
not be cited as one.

## 7. Constant binding

The two amended figures are pinned by test so a refactor cannot drift from this
amendment silently:

| Constant | Value | Pinned by |
| --- | --- | --- |
| `store.ActiveOnlyPlanningPayloadBytes` | `32 GiB` | `TestPostgresCapacityPlanningBasis` |
| `store.CombinedPlanningPayloadBytes` | `64 GiB` | `TestPostgresCapacityPlanningBasis` |
| `store.OverlapBudgetMultiplier` | `2` | `TestPostgresCapacityPlanningBasis` |
| the amended basis actually reaching the decision path | — | `TestOverlapBudgetUsesAmendedBasis` |

The overlap computation (`ComputeOverlapBudget`) is unchanged: it still applies
the multiplier to the active basis and compares it against projected
active+archived total. Only the basis moved, so `2 × 32 GiB = 64 GiB` follows
from the existing formula rather than from a second, independent constant that
could drift.

## 8. Approval discipline

1. This amendment authorizes **numbers**, not behaviour. It does not authorize a
   production deployment, a merge, or a claim that capacity has been achieved.
2. No implementation PR may restate this as "E1 PASS". The only permitted
   statements are "basis amended" and, once the runs in §6 exist, "measured at
   the amended shape: <result>".
3. Raising the node ceiling, changing retention, or changing the multiplier
   requires a **further** dated amendment. None of those is granted here.
4. If the amended basis still cannot be met after bounded verification, the
   outcome is a **specific reported reason** — not an open-ended search for
   further compression and not a silent second re-basing.
