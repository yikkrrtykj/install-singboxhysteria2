# E1 — post-partition capacity acceptance (measured)

Status: **MEASURED ON THE SHIPPED PARTITIONED SCHEMA.** This is the run the capacity
amendment (`docs/um/um-127/15-postgresql-capacity-amendment.md`) requires before E1
can be called anything better than a budget. It measures one representative
worst-case shape end to end and reports, separately, what was **measured** and what
was **projected**.

Supersedes nothing. `e1-postgresql-capacity.md` and `e1-capacity-decision.md` remain
as the record of the **pre-amendment** investigation (5 GiB basis, 60 s cadence
decision) and are not rewritten; this page is the acceptance run against the
**amended** basis (32 GiB active / 64 GiB active+archive).

## 1. Shape measured

| Dimension | Value | Why this value |
| --- | --- | --- |
| Nodes | **150** | the frozen global quota; not raised, not lowered |
| Cadence | **30 s** | the fastest the contract allows, i.e. the most rows a compliant deployment can produce |
| Retention window | **30 d** | the frozen active window |
| Inbounds per node | **8** | the per-event cap |
| Epochs per (node, inbound) | **2** | epoch churn: a second full set of bucket rows for the same window |
| Days actually seeded | **10** | a 30-day seed at this cadence does not fit any sane run time; see §2 |
| Tables measured | **all** | every physical relation the schema creates, not a chosen subset |

30 s is deliberately **not** the 60 s default. A capacity claim that holds only at
the default is not a worst-case claim, and the contract permits 30 s. The 60 s
default is then a *subset* of this measurement: fewer rows, same per-row cost.

## 2. What is measured and what is projected

The distinction is load-bearing, so it is stated before the numbers.

**Measured.** Every byte figure comes from the PostgreSQL catalogue after the seed:
`pg_total_relation_size` per **physical relation** (`relkind = 'r'`), summed per
logical table by `pg_partition_root`. That counts heap, indexes and TOAST once each,
never the parent (a partitioned parent is `relkind = 'p'` and occupies no storage).
Row counts come from `COUNT(*)` on the logical table. MVCC state comes from
`pg_stat_user_tables`. I/O and CPU evidence comes from `pg_stat_database`,
`pg_stat_io` and `pg_stat_checkpointer`. WAL comes from `pg_ls_waldir()`.

**Projected.** The 30-day figure is the measured 10-day figure scaled by `30/10`.
The per-row cost is measured; the row count is arithmetic. Every projected figure is
labelled `projected` and the per-row cost is printed next to it so the scaling can be
checked rather than trusted.

**Derived, not seeded.** The active+archive figure is `2 × active`, which is the
contract's Policy-B cap (`OverlapBudgetMultiplier`). It is not a second copy of the
data: archived rows live in later partitions of the **same** parent table, so their
per-row cost is identical to the active rows measured here. The derivation is
therefore anchored on a measurement, and the multiplier is the contract's own number
rather than a guess.

## 3. Why the run was repeated, and what each attempt taught

Three attempts, each stopped by a real defect rather than by a timeout being unlucky.

1. **The cluster was misconfigured for bulk insert.** `checkpoint_timeout = 30 s` (a lab
   setting, not the PostgreSQL default of 5 min) under continuous insert load with
   `full_page_writes = on` produced **388,660 full-page images and 12 GB of WAL for
   2.1 GB of stored data** — 5.7x write amplification — and the seed slowed to the point
   where the run would not have finished. It was stopped at 40 nodes / 1,149,200 rows
   and its schema dropped. The acceptance run uses `checkpoint_timeout = 20 min`,
   `max_wal_size = 8 GB`, with **`fsync`, `synchronous_commit` and `full_page_writes`
   left ON** (the durability settings the Center verifies at startup). Full-page images
   fell by roughly two orders of magnitude.
2. **The measurement phase could not count its own tables.** The seed completed, then
   `COUNT(*)` on the largest table hit the pool's `statement_timeout` (SQLSTATE 57014) —
   the timeout the store sets on every connection, which is right for serving and wrong
   for a one-off acceptance count. Fixed by pinning one connection for the measurement
   with `statement_timeout = 0`, and by reporting an unavailable count as `UNAVAILABLE`
   instead of aborting the run.
3. **The harness under-seeded the bounded tables.** An independent review found that
   `report_dedupe` was seeded with only the snapshot share of report ids (2,880/day at
   30 s) and not the metrics share (1,440/day), so the 8-day bound was 1.5x too small;
   the same review found the 60 s projection halved the whole bounded set when only the
   snapshot share scales. Both are fixed, and the figures below come from the corrected
   harness — which is why they are slightly larger than the first accepted run.

This is recorded because it changes what the WAL figure means: **the WAL footprint is
a configured quantity, not a property of the data.** The budget line must be read
against `max_wal_size`, and §6 does exactly that.

## 4. Environment

| Item | Value |
| --- | --- |
| PostgreSQL | 17.8, x86_64-windows, 64-bit (msvc-19.44) |
| Host CPU | Intel Core i7-14650HX, 24 logical processors, 1 socket |
| Host RAM | 31.7 GiB |
| Storage | one 953.9 GiB SSD; C: 243.4 GiB and D: 709.6 GiB are **partitions of that one device** |
| Data location | tablespace `e1_measure` on `D:/pgts/e1`; WAL and catalogue on C: |
| `shared_buffers` | 128 MiB (`16384` x 8 kB) |
| `work_mem` / `maintenance_work_mem` | 4 MiB / 64 MiB |
| `effective_cache_size` | 4 GiB |
| `max_wal_size` / `checkpoint_timeout` | 8 GB / 20 min |
| `fsync` / `synchronous_commit` / `full_page_writes` | on / on / on |
| `wal_level` | replica |
| `block_size` / `wal_block_size` | 8192 / 8192 |
| autovacuum | **on** (default thresholds) |

Two honest notes about this environment:

1. **C: and D: are one physical device.** Byte accounting is unaffected — a
   tablespace reports its own bytes — but I/O contention is not: WAL on C: and data
   on D: compete for the same controller and NAND. A deployment that separates them
   gets better throughput, not different bytes.
2. **`shared_buffers` is 128 MiB**, far below the 25 % of RAM rule of thumb. It makes
   this a *pessimistic* environment for write throughput and an *optimistic* one for
   nothing that matters to capacity: stored bytes are a function of the row, not of
   the cache.

## 5. Result

Measured on **210 physical relations** (the whole shipped schema, every leaf, no parent counted).

### 5.1 Measured, 10 days seeded (150 nodes, 30 s, 8 inbounds, 2 epochs)

| Logical table | Rows | GiB | Bytes/row |
| --- | --- | --- | --- |
| `snapshots` | 4,320,000 | **7.462** | **1,854.7** |
| `report_metrics` | 2,160,000 | **3.137** | **1,559.4** |
| `traffic_observation_buckets` | 2,304,000 | **1.323** | **616.5** |
| `report_dedupe` (8-day bound) | 5,184,000 | **1.475** | 305.5 |
| `nonce_dedupe` (24 h bound) | 648,000 | **0.179** | 296.6 |
| `node_latest` | 150 | 0.053 | — |
| everything else | — | 0.004 | — |
| **all relations** | | **13.634** | |

heap **11.027 GiB**, indexes **2.602 GiB**, TOAST **0.002 GiB** (payloads stay inline),
`pg_database_size` **13.649 GiB**. Seed took **1 h 4 m 49 s** (snapshots 48 m 15 s,
metrics 2 m 20 s, buckets 6 m 46 s, dedupe 6 m 39 s, nonce 49 s) and wrote **13.075 GiB**
of blocks from the client side; **323 checkpoints** and **547,960** WAL full-page images.

MVCC: **14,504,148 live tuples, 1 dead tuple** at measurement time. That is not a typo
and it is not a clean-room artefact: autovacuum ran throughout, `node_latest` is the
only table taking UPDATEs (one per report, 4.32 M of them), and it is kept at ~54 MiB
instead of growing without bound. Dead-tuple bloat is therefore **not** a capacity
factor at this shape — the table that churns is tiny.

### 5.2 Projected to 30 days

| Component | 10 d measured | ×3 | Treatment |
| --- | --- | --- | --- |
| `snapshots` + `report_metrics` + `traffic_observation_buckets` | 11.922 GiB | **35.766 GiB** | windowed, scaled |
| `report_dedupe` + `nonce_dedupe` | 1.655 GiB | 1.655 GiB | **bounded, NOT scaled** |
| steady state (nodes, `node_latest`, catalog, ledger) | 0.058 GiB | 0.058 GiB | not windowed |
| **active** | | **37.478 GiB** | |
| **active + archive (2× policy B)** | | **74.956 GiB** | |

### 5.3 Verdict against the amended basis

| Basis | Measured/projected | Verdict |
| --- | --- | --- |
| **32 GiB active**, 150 nodes @ **30 s** | **37.478 GiB** (117 %) | **EXCEEDS by 5.48 GiB** |
| **64 GiB active+archive**, 150 nodes @ **30 s** | **74.956 GiB** (117 %) | **EXCEEDS by 10.96 GiB** |
| **32 GiB active**, 150 nodes @ **60 s** (derived) | **25.73 GiB** (80 %) | PASS, 20 % headroom |
| **64 GiB active+archive**, 150 nodes @ **60 s** (derived) | **51.47 GiB** (80 %) | PASS, 20 % headroom |

**The 60 s figure is derived, and only what actually scales was scaled.** The snapshot
report rate falls from 2,880 to 1,440 per node per day, so `snapshots` halves — and the
bounded pair scales by **two thirds**, not one half: at 30 s a node files 2,880 snapshot
reports **and 1,440 metrics reports** per day, so `report_dedupe` (and the `nonce_dedupe`
entry each report creates) holds 4,320 rows per node per day; at 60 s it holds
1,440 + 1,440 = 2,880. `report_metrics` itself does not change with cadence (the agent
sends it every 60 s regardless) and the 15-minute traffic buckets do not either.

Two earlier versions of this paragraph were wrong in opposite directions. Halving the
whole total produced 18.5 GiB and a false 58 % headroom. Halving the bounded pair along
with the snapshot rate produced 25.20 GiB — better, but still 0.5 GiB optimistic, because
it treated the metrics share of the dedupe tables as cadence-driven. The harness now
seeds both shares and scales only what scales.

### 5.4 What the failure means, precisely

The basis is **not** wrong for the product as configured: at its documented **60 s
default** the whole active set is 25.73 GiB, inside 32 GiB with 20 % headroom. What does
not fit is the **fastest cadence the contract allows, applied to every node at once**.

Per-node cost, measured, at this shape:

| Cadence | GiB per node over 30 d | 150 nodes |
| --- | --- | --- |
| 60 s | 0.1716 | 25.73 GiB (80 % of 32) |
| 30 s | 0.2499 | 37.48 GiB (117 % of 32) |

So the operational limit inside the frozen 32 GiB is **≈80 of the 150 quota nodes at
30 s with the rest at 60 s** (`25.73 + n×0.0783 ≤ 32`). Beyond that, either the cadence
of some nodes moves back to 60 s or the basis is exceeded — and the basis is an Owner
number, not something this measurement is allowed to move.

## 6. Disk budget check (the 160 GiB class)

The amendment's §4 table, line by line, against what was measured here.

| Item | Budget | Measured / derived | Verdict |
| --- | --- | --- | --- |
| OS + packages + binaries + logs | ≤16 GiB | **not measured** — an OS property of the host, not of this schema | assumption, unchanged |
| PostgreSQL data directory (combined basis) | ≤64 GiB | **74.96 GiB @30 s**, **51.47 GiB @60 s** | **over by 10.96 GiB @30 s**, fits @60 s |
| WAL + archive backlog + rewrite/temp | ≤24 GiB | WAL directory **8.00 GiB** (= `max_wal_size`, configured), rewrite workspace **≈11.19 GiB**, query temp **0 B** ⇒ **≈19.2 GiB** | fits, but see the `max_wal_size` note |
| Backups, 2 local compressed copies | ≤24 GiB | **measured**: a 319 MB schema dumps to **10.1 MiB** (`pg_dump -Fc`) and **1.89 MiB** after the product's tar+gzip step — **0.6 %** of the data. Two copies at the budget's own 12 % assumption: **17.99 GiB @30 s**, 12.35 GiB @60 s | fits, far better than the 35–45 % assumed |
| Free headroom (VACUUM, growth, emergency floor) | ≥32 GiB | not directly measurable; the rewrite figure above is the binding consumer | unchanged |
| **Total** | **≤160 GiB** | **160.1 GiB @30 s**, **131.0 GiB @60 s** | **fits @60 s with ~29 GiB slack; @30 s it does not fit at all** |

Three notes that matter more than the totals:

1. **The WAL line is a configured quantity.** `pg_ls_waldir()` reported exactly
   `max_wal_size` (8 GB) because the directory is kept preallocated. The budget line
   therefore holds *for this configuration*; raising `max_wal_size` to 16 GB would
   consume the whole 24 GiB line on WAL alone. This is why the setting is recorded in
   §4 rather than assumed.
2. **The rewrite figure is the largest single relation**, not the largest table: one
   monthly `snapshots` partition holds about half of the 22.39 GiB the table reaches at
   30 days. `VACUUM FULL` / a rewrite of that partition needs ≈11.19 GiB of free space
   *while* the data directory is full, which is exactly what the 32 GiB headroom line
   exists for.
3. **The backup ratio is measured on synthetic-but-same-shape data** (a partially
   seeded database of the shipped schema, 162,400 snapshot rows, 319 MB). Repetitive
   ids compress better than production ids will, so the honest reading is "0.6 %
   measured, 12 % assumed for the budget, and even 20 % would still fit". The line is
   not the risk; the data directory is.

**Recommendation, stated as a recommendation because 160 GiB is a candidate spec:**
160 GiB is sufficient for the documented 60 s default with ~29 GiB of slack. If
fleet-wide 30 s is a configuration the product intends to support, the same host totals
**160.1 GiB** — arithmetically *over* 160, not merely inside it without margin. The
earlier revision of this page reported 158.9 GiB, which was computed on a bounded set
that the harness had under-seeded by the metrics share; the correction is 1.2 GiB and it
moves the 30 s verdict from "fits with no margin" to "does not fit". In that case
**≈192 GiB** is the honest spec, or the 30 s population is capped at ~80 nodes, which
costs nothing and changes no contract number. No change to the 32/64 GiB database budget
is proposed, and none is needed: the shortfall is the disk class, not the database
budget.

## 7. What this run does not prove

- **It does not prove 30 days.** 10 days were seeded and measured; the 30-day figure
  is those bytes scaled by 3. The per-row cost is measured, the row count is arithmetic.
- **It does not prove the 60 s shape by measurement.** That figure is derived (§5.3).
  A separate 60 s run would be a smaller repeat of the same harness.
- **It does not prove 2-inbound deployments.** 8 inbounds (the cap) was measured; a
  2-inbound shape produces fewer, narrower rows, so it is bounded by this run rather
  than measured by it.
- **It does not prove a real disk filling up**, nor the 70/80/90/95 ladder crossing at
  the right moment on a real host — that is E2's external item.
- **It does not prove the OS/logs 16 GiB line**, which is a host property.
- **It does not prove backup *restore*** at this size, only the artifact size. Restore
  is E3 and was drilled at a much smaller size.

What it does prove is the thing the amendment asked for: on the **shipped partitioned
schema**, at the **worst-case legal shape**, the per-row cost is measured, the total is
known, and the answer is a number rather than a budget — **37.478 GiB active, which is
117 % of the 32 GiB basis**, with the 60 s default at **80 %**.

The full run report is committed beside this page as
[`e1-acceptance-run-30s.log`](e1-acceptance-run-30s.log): every figure above appears
there exactly as the harness emitted it, so the prose can be checked against the run
without re-running it.

## 8. Reproduce

```bash
export UM_TEST_POSTGRES_DSN='postgres://postgres:postgres@127.0.0.1:55432/e1_accept?sslmode=disable'
export UM_E_E1_ACCEPT=1 UM_E_E1_CADENCE=30 UM_E_E1_NODES=150 UM_E_E1_DAYS=30
export UM_E_E1_MEASURED_DAYS=10 UM_E_E1_INBOUNDS=8 UM_E_E1_EPOCHS=2
export UM_E_E1_REPORT="$PWD/../.scratch/e1_accept_report.txt"
cd um && go test ./internal/store -run TestE1PostPartitionCapacityAcceptance -v -timeout 6h
```

The run takes about 1 h 5 m of seeding plus ~5 minutes of counting on the hardware in
§4, and writes its report to `UM_E_E1_REPORT` as well as the test log, because a
measurement whose only copy is a test log disappears with the log. **The test FAILS by
design when the projection exceeds the basis** — a capacity acceptance that passes by
being quiet about the number is not an acceptance.

