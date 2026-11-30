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

## Required follow-up (E1, not yet done)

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
