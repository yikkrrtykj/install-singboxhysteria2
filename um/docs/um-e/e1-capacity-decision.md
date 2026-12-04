# E1 capacity — the decision, quantified

> **Historical record: the decision below was taken.** The Owner chose **Option A**
> — raise the planning basis — rather than move the default cadence to 120 s. The
> PostgreSQL budget is now **32 GiB active / 64 GiB active+archive** with the 60 s
> default retained (`docs/um/um-127/15-postgresql-capacity-amendment.md`), and the
> acceptance run against it is
> [`e1-post-partition-acceptance.md`](e1-post-partition-acceptance.md).
>
> Read the rest of this page as the analysis that produced that choice, not as a
> current gate: every "FAIL" below is measured against the **withdrawn 5 GiB**
> basis.

The frozen active planning basis is **5 GiB**. Measured PostgreSQL cost is **1,370.1
bytes per snapshot row** (payload ≈ 807 B; the rest is tuple header, index and page
overhead). This document turns that measurement into the exact choices available,
using numbers rather than adjectives.

## What the measurement says, per cadence

`snapshots` at **150 nodes × 30 days**, plus the other tables scaled by the ~8 %
overhead observed in the full-database measurement:

| Cadence | Rows stored | `snapshots` | + other tables | vs **5 GiB** |
| --- | --- | --- | --- | --- |
| 30 s | 12,960,000 | 16.54 GiB | **17.86 GiB** | FAIL |
| **60 s (contract planning default)** | 6,480,000 | 8.27 GiB | **8.93 GiB** | **FAIL (measured)** |
| 120 s | 3,240,000 | 4.13 GiB | **4.46 GiB** | **PASS (within range; MEASURED at 3.69 GiB)** |
| 300 s (contract maximum) | 1,296,000 | 1.65 GiB | **1.79 GiB** | **PASS (within range; MEASURED at 1.48 GiB)** |

The contract allows node cadence anywhere in **30–300 s** (`04` rev-7 L486: "range
120..600 s for the frozen 30..300 s cadence"). So **120 s and 300 s are contract-legal
values**, not workarounds.

## THE FULL 30-DAY WINDOW, STORED — no projection at all

`UM_E_CAPACITY_FULL=1 UM_E_CAPACITY_CADENCE=120 UM_E_CAPACITY_NODES=150
UM_E_CAPACITY_DAYS=30` stores the COMPLETE planning window and measures it:

```
FULL 30-DAY RESULT (stored, not projected):
  nodes=150 days=30 cadence=120s
  snapshots rows = 3,240,000 (all present)
  snapshots physical size = 3.68 GiB
  per row = 1220.6 B
  whole database (all Center tables) = 3.76 GiB
  ingest duration = 36m22s
  VERDICT: snapshots fit the 5 GiB active basis at this cadence (MEASURED)
```

This closes the last E1 gap. The earlier 1-day projection said 3.69 GiB; the actual
stored month measured **3.68 GiB** — the projection was accurate to ~0.3 %, and the
number is now observed rather than derived. **120 s is confirmed, by measurement, to
fit the frozen 5 GiB active basis with the whole database at 3.76 GiB.**

## rev-7 traffic tables — now MEASURED (previously NOT-RUN)

`UM_E_CAPACITY=1 go test -run TestPostgresTrafficCapacityMeasurement` seeds **150 nodes
x 2 inbounds x 96 buckets/day** (the fixed 900 s bucket) and measures both rev-7 tables:

| Relation | Rows (1 day) | Bytes | Per row | 30-day projection |
| --- | --- | --- | --- | --- |
| `traffic_observation_buckets` | 28,800 | 18,931,712 | **657.4 B** | 864,000 rows ≈ **0.53 GiB** |
| `traffic_observation_reports` | 9,600 | 9,248,768 | **963.4 B** | **ring-bounded, does not grow** (64/node) ≈ **0.01 GiB** |
| **total traffic** | | | | **≈ 0.54 GiB** |

**Conclusion: the traffic side is NOT the capacity risk.** At this shape it is ~0.54 GiB
against the snapshot table's 3.68–8.27 GiB — roughly **15 %** of the snapshot cost. The
traffic does NOT change the decision: cadence remains the lever because `snapshots`
dominates.

**Correction:** an earlier revision reported 0.19 GiB. That was wrong for two reasons —
the fixture wrote one report per FOUR 900 s buckets (a 4x under-sample of its own stated
"96 buckets/day" shape), and it projected `traffic_observation_reports` as growing for 30
days although the store keeps a **64-report/node raw ring** with CASCADE-deleted child
observations. Only the BUCKET table grows with time. The re-measured fixture now writes
every bucket, drives the ring past its bound so the pruning is asserted, and projects each
table by its real growth law.

(Measured sample is 1 day with an explicit projection; not a full-month PASS.)

## Storage engineering was measured and ruled out

| Change | Measured effect |
| --- | --- |
| `report_id` UUID + `body_sha256` BYTEA | −9 % ⇒ 60 s still **8.13 GiB** (over) |
| Heap `fillfactor=90` | **worse** (1,048.6 B/row) |
| `payload_json STORAGE MAIN` | no change (payload stays inline) |
| Drop `(node_id,report_id)` unique index | small saving, and it removes a correctness guarantee |

**No storage change closes the gap at 60 s.** Only the row COUNT does.

## The three legitimate options

### Option A — raise the planning basis (no cadence change)

Re-base the active planning basis for PostgreSQL to **~9 GiB active** (measured 8.93
GiB at 60 s, plus headroom), and the overlap cap to **~18 GiB**.

- Pro: keeps the 60 s monitoring resolution the product was designed around.
- Con: changes an Owner-approved number; requires the disk budget to grow.
- This is a **pure Owner policy decision**, not an engineering one.

### Option B — move production cadence to 120 s, or 300 s (no basis change)

- **120 s ⇒ MEASURED 3.69 GiB for `snapshots` (~4.0 GiB with other tables)** — comfortably
  inside 5 GiB with ~20 % headroom.
- **300 s ⇒ MEASURED 1.48 GiB for `snapshots` (~1.6 GiB with other tables)** — large
  headroom, but coarser monitoring resolution.
- Pro: **needs no contract change at all** — both values are already legal.
- Con: monitoring sees fewer samples. At 120 s a node reports every 2 minutes, which is
  still well inside the "freshness" window the Monitor uses
  (`age_seconds ≤ max(2 × cadence, 120)`).

### Option C — re-scope payload or retention

Reduce the stored body, or shorten the 30-day active window. **Not recommended**: this
weakens a security/data retention contract, which the directive forbids without an
explicit Owner decision. It is listed only for completeness.

## Recommendation

**Option B at 120 s** is the only path that keeps every frozen number intact AND keeps
monitoring useful:

- it needs **no** contract amendment (cadence 120 s is inside 30–300 s);
- it leaves the 5 GiB basis untouched and passes it with headroom;
- it preserves 2-minute monitoring resolution, which is adequate for the product's
  freshness semantics.

If the Owner prefers to keep 60 s, then **Option A** is required: the basis must become
~9 GiB active / ~18 GiB overlap, recorded as an amendment.

## What this work did NOT do

- It did **not** change the cadence default in the shipped configuration.
- It did **not** change the 5 GiB basis, the 10 GiB overlap, or any retention window.
- It did **not** disable any capacity alarm.

The measured mismatch is reported, quantified, and left for the Owner.

## Unrelated but recorded

At 30 s the projection is **17.86 GiB**, i.e. 3.6× the basis. If any operator configures
the fastest allowed cadence on this hardware, the basis is exceeded by a wide margin —
which is why this decision matters beyond the default.