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

## 3. Why the run was repeated once, and what the first attempt measured

The first attempt ran on a cluster left with `checkpoint_timeout = 30 s` (a lab
setting, not the PostgreSQL default of 5 min). Under continuous insert load with
`full_page_writes = on`, that produced **388,660 full-page images and 12 GB of WAL
for 2.1 GB of stored data** — 5.7x write amplification — and the seed slowed to the
point where the run would not have finished inside its timeout. It was stopped at
40 nodes / 1,149,200 rows and its schema dropped.

The acceptance run uses `checkpoint_timeout = 20 min`, `max_wal_size = 8 GB`, with
**`fsync`, `synchronous_commit` and `full_page_writes` left ON** (the durability
settings the Center verifies at startup). Full-page images fell by roughly two
orders of magnitude and WAL amplification by ~3.4x.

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

<!-- RESULTS: filled from .scratch/e1_accept_report.txt -->

## 6. Disk budget check (the 160 GiB class)

<!-- BUDGET: filled after the backup measurement -->

## 7. What this run does not prove

<!-- LIMITS: filled with the result -->
