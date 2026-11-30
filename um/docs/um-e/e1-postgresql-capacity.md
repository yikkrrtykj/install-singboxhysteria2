# UM-E E1 — PostgreSQL capacity measurement (E1 baseline)

Status: **MEASURED SAMPLE + EXPLICIT PROJECTION. NOT A CAPACITY PASS.**
Recorded: 2026-11-30, local isolated PostgreSQL 17.8 (Windows/amd64, 24 logical CPUs,
`fsync=on`, `synchronous_commit=on`, `full_page_writes=on`).

Reproduce:

```bash
export UM_TEST_POSTGRES_DSN='postgres://um_migrator:***@127.0.0.1:55432/um_test?sslmode=disable'
export UM_E_CAPACITY=1
cd um && go test ./internal/store -run TestPostgresCapacityMeasurement -v -timeout 30m
```

## Dataset actually seeded

| Item | Value |
| --- | --- |
| Events | 2 |
| Nodes | 150 (100 Linux VPS + 50 Windows terminal) |
| Snapshots | 1 day per node at 60 s cadence = **216,000 rows** |
| Metrics | 10 nodes × 96 reports (900 s buckets) |
| Snapshot payload | realistic rev-5 body (~620 B JSON, BYTEA byte-exact) |

## Measured physical sizes (heap + indexes + TOAST)

| Relation | Bytes | MiB |
| --- | --- | --- |
| `snapshots` | 263,716,864 | **251.50** |
| `report_metrics` | 32,768 | 0.03 |
| `report_events` | 40,960 | 0.04 |
| `report_event_reports` | 24,576 | 0.02 |
| `report_dedupe` | 24,576 | 0.02 |
| `seq_dedupe` | 16,384 | 0.02 |
| `nonce_dedupe` (empty in this run) | — | — |
| `traffic_observation_*` (empty in this run) | ~131 kB | 0.13 |
| `nodes` / `node_boot` / `node_keys` / `node_config*` | < 200 kB | < 0.2 |
| `umc_*` (auth/session/TOTP) | ~180 kB | 0.17 |
| `security_ledger` (mirror) | 16,384 | 0.02 |
| **sum(table sizes)** | **286,752,768** | **273.47** |
| **`pg_database_size`** (incl. catalog, free space) | **324,256,271** | **309.23** |

## Per-row cost and 30-day projection

- `snapshots`: 216,000 rows → 263,716,864 B ⇒ **1,220.9 bytes per snapshot row**
  (heap + indexes + TOAST; the ~620 B payload is TOAST-compressed but the tuple +
  index overhead dominates).
- 30-day projection at the **60 s planning cadence** for 150 nodes:
  150 × 1,440 × 30 = **6,480,000 rows ≈ 7.37 GiB for `snapshots` alone**.

## What this means against the frozen planning basis

The frozen planning basis is **5 GiB active** with **10 GiB active/archive overlap**.
`snapshots` alone, at the 60 s planning cadence, projects to **≈7.37 GiB**, i.e.
**above the 5 GiB active basis before any other table is counted**.

This is a **real, measured discrepancy** and must not be presented as a pass:

- It is **not** evidence that PostgreSQL is unusable — it is evidence that the
  *basis itself* was sized for the SQLite payload encoding plus a different
  cadence assumption, and that PostgreSQL tuple/index overhead at 60 s cadence
  does not fit 5 GiB.
- The SQLite rev-5 model in `docs/um/um-a/05-retention-capacity-backup.md`
  assumes ~120 B/row and ≈5,570 rows/day/node. The measured 1,220.9 B/row here is
  the PostgreSQL physical cost of a **full rev-5 snapshot payload**, which is
  larger than the 120 B planning row. The two are not the same quantity and the
  E1 model must reconcile them explicitly before any capacity gate is claimed.
- 30 s worst-case cadence would double the row count and therefore roughly double
  this figure (≈14.7 GiB for `snapshots` alone).

## Where the bytes actually go (E1 breakdown, 20,000-row clean fixture)

Measured with `UM_E_CAPACITY=1 go test ./internal/store -run TestPostgresCapacityBreakdown`.
Payload average is **807 B** of JSON per snapshot; the Center stores it verbatim as
`BYTEA` in the same row.

| Component | B/row | 30-day @60 s, 150 nodes |
| --- | --- | --- |
| heap (tuple header + inline payload + ids + timestamps) | **1,170.6** | **7.06 GiB** |
| TOAST (out-of-line payload) | 0.0 | 0.00 GiB |
| TOAST index | 0.0 | 0.00 GiB |
| indexes (3 on `snapshots`) | **199.5** | **1.20 GiB** |
| **total** | **1,370.1** | **8.27 GiB** |

Index detail per row: `snapshots_node_id_report_id_key` 106.5 B,
`idx_snapshots_node_collected` 69.6 B, `snapshots_pkey` 23.3 B.

### What this tells the Owner

1. **The payload is not the problem.** 807 B of JSON becomes ~1,171 B of heap, i.e.
   **~364 B (45 %) is per-row overhead** (23-byte tuple header, alignment, 8 KiB
   page slack, id columns stored as TEXT). Compression therefore has little room:
   the data is already incompressible text.
2. **TOAST is not used** because an 807 B payload stays inline. Deliberately
   forcing it out-of-line would ADD pointer+index bytes and make the projection
   worse, not better.
3. **Cadence is by far the strongest lever.** The rev-7 contract allows 30–300 s.
   At **300 s** the row count falls 5× and the same table projects to
   **≈1.65 GiB** — comfortably inside the 5 GiB basis. At 60 s it is 8.27 GiB.
4. **Identity columns are frozen as TEXT** (contract `13` T6): `body_sha256` costs
   65 B on disk where `BYTEA` would cost 32 B, and `report_id` 37 B where `uuid`
   would cost 16 B. That is ≈54 B/row ≈ **0.33 GiB** over 30 days — real but not
   decisive, and narrowing them is a **reviewed contract change**, not a free
   optimisation.
5. **`node_latest` duplicates one snapshot per node** — negligible at 150 nodes.

### Consequence

The 8.27 GiB is not a PostgreSQL defect and not a reason to abandon PostgreSQL; it
is the arithmetic consequence of **60 s cadence × 150 nodes × 30 days** for an
807 B payload with TEXT identities. The contract's 5 GiB basis and its 60 s
planning cadence are mutually inconsistent on PostgreSQL at this payload size.

### Required follow-up (E1, not yet done)

1. Re-derive the E1 model with **measured** per-row bytes per class instead of the
   rev-5 planning constants, and state the cadence assumption explicitly.
2. Measure the rev-7 traffic tables under stable epoch and restart churn
   (this run left them empty).
3. Evaluate the storage optimisations the ADR allows (payload dedupe between
   `snapshots` and `node_latest`, typed projections, TOAST tuning) and re-measure.
4. If the reconciled model still exceeds the 5 GiB basis, present the Owner with
   the measured numbers and the two options (accept a larger disk basis, or reduce
   cadence/retention) — **without** silently relaxing the contract.

## Honest gate status

| Gate | Status |
| --- | --- |
| E1 measurement harness exists and runs | IMPLEMENTED / VERIFIED-IN-ISOLATION |
| E1 full 30-day dataset measured (not projected) | **NOT-RUN** |
| E1 rev-7 traffic capacity measured | **NOT-RUN** |
| E1 capacity within 5 GiB active basis | **FAIL (measured projection 7.37 GiB for snapshots alone)** |
| E1 capacity PASS | **NOT CLAIMED** |
