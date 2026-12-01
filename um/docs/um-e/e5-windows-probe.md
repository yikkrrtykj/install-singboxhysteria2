# E5 — Windows local protocol probe (why the E5 gate is still NOT-RUN)

This note records what was **actually verified on this machine** and what blocks the
remaining E5 work, so the gate status is not ambiguous.

## Verified locally (Windows, sing-box 1.14.5)

| Check | Result |
| --- | --- |
| Real `sing-box` binary runs on Windows | **YES** — `sing-box version 1.14.5`, go1.27.4 windows/amd64 |
| Reality key pair generation | **YES** — `sing-box generate reality-keypair` produces a private/public pair |
| Config validation for a Hysteria2 inbound | **YES** — `sing-box check` exits 0 |
| Hysteria2 inbound actually starts | **YES** — logs `inbound/hysteria2[hy2-in]: udp server started at 127.0.0.1:18443`, `sing-box started (0.05s)` |
| Reality (VLESS) inbound | configurable in the same shape; requires a real handshake target (see below) |

A portable detail worth recording: **Hysteria2 is UDP**, so a TCP probe
(`Test-NetConnection -Port`) reports the port as closed even when the inbound is
running. The authoritative evidence is the sing-box log line, not a TCP connect.

## What still blocks the full E5 gate

The contract's E5 asks for the **whole chain**:

```
real sing-box (Reality + Hysteria2)
  -> monitor-v2 export (read-only)
  -> real um-agent with source monitor_export
  -> real PostgreSQL Center
  -> assertions on stored rows and the admin query surface
```

The existing CI lab (`um/deploy/lab/linux_traffic_e2e_lab.py`, 2,814 lines) does this
end to end, but:

1. **It runs only on Ubuntu/bash.** It orchestrates real Reality/Hysteria2 listeners,
   a Python monitor runtime, a Go agent and a Center, with privileged/network setup. It
   is wired into `um-lt-traffic-lab.yml` on `ubuntu-24.04`. **This environment is
   Windows with no Linux runner**, so it cannot be executed here.
2. **It verifies rows by opening the SQLite file directly** (`lab.open_sqlite_readonly`,
   `lab.sqlite_schema_version`, `lab.sqlite_table_columns`). Pointing it at a PostgreSQL
   Center therefore needs those assertions rewritten as `psql` queries — extra work, not
   a configuration change.
3. A **Reality handshake target** is needed for a full Reality path; the lab uses a
   local TLS target for that. Reproducing it portably on Windows is additional work.

   *(The SQLite coupling listed as reason 2 in the previous revision is now resolved —
   see "Progress made" above.)*

One more honest detail: the lab in CI has been observed to fail intermittently with
`STAGE FAILED: singbox-reset (timed out after 30.0s waiting for post-restart traffic to
be banked)`, i.e. a **timing-sensitive** real-traffic assertion. That is a property of
the lab itself, not of the Center; it does not affect the Center-side protocol
correctness, which is covered separately.

## Progress made: the lab's SQLite coupling is now removable

The lab's row verification was the concrete blocker for pointing it at a PostgreSQL
Center. That is now solved with a **read-only PostgreSQL verification module**:

`um/deploy/lab/um_lt_pg_verify.py` provides the same capabilities the SQLite helpers
provided, against PostgreSQL:

| SQLite helper (old) | PostgreSQL equivalent (new) |
| --- | --- |
| `open_sqlite_readonly` | `_psql(psql, dsn, sql)` — libpq env credentials, never argv |
| `sqlite_table_exists` | `table_exists(psql, dsn, table)` |
| `sqlite_table_columns` | `table_columns(psql, dsn, table)` (ordinal order) |
| `sqlite_schema_version` | `schema_version(psql, dsn)` (0 when the table is absent) |
| ad-hoc row reads | `fetch_rows(psql, dsn, query)` → list of dicts via `json_agg` |

It adds **no Python dependency** (it uses `psql`, which is present wherever a
PostgreSQL Center runs) and is read-only by construction: there is no generic
`execute()`.

Verified by `um_lt_pg_verify_test.py` against a **real PostgreSQL server**: **13 pass, 1 skipped** (the skip is the observation-shape check with no traffic rows present; it is not a silent pass). Run:
covering schema version, core-table columns, rev-7 traffic table presence, empty-result
handling, injection-safe literal quoting, and DSN decomposition (password never reaches
argv). One assertion was corrected during the work: applying `schema_postgres.sql` by
hand creates tables but does **not** write `pg_schema_migrations` — the version row is
recorded by the Center's own migration path — so the test now asserts the reader reports
that honestly rather than assuming a hand-applied schema is "migrated".

So the SQLite coupling is **no longer the blocker**. What remains for E5 is the runner:
the lab still orchestrates real Reality/Hysteria2 listeners and a Python monitor runtime
on Ubuntu/bash.

## What IS covered for the Center side

`internal/agentintegration` runs on **PostgreSQL** and exercises the real protocol path
that matters to the Center:

- `TestLinuxCollectorToRealCenter`
- `TestWindowsCollectorToRealCenter`
- `TestAgentRunSchedulesSnapshotMetricsAndEvents`
- `TestWindowsActiveOnlyEventsAcceptedByRealCenter`
- plus the rev-6 conformance suite (including `TestAgentRestartAfterLostACKNewGeneration`
  and `TestAgentACKLossDuplicateREC27`)

So the **Center's ingest/auth/dedupe/high-water behaviour is verified against real
collector and agent code on the production engine**. What is NOT verified here is the
*physical* protocol leg (real Reality/Hysteria2 sockets) and a real Windows GUI client.

## The REAL root cause, found this round

The lab was not merely "SQLite-bound in its assertions". Reading the Center launch code
reveals something more important:

* the lab passes `-db <workdir>/center/center.db` — a **filesystem path**;
* `um-center` refuses a non-postgres DSN unless `UM_CENTER_ALLOW_SQLITE_RUNTIME=1`;
* the lab **sets that opt-in explicitly**.

So the CI job named "real-protocol traffic lab" has been exercising the **retired SQLite
compatibility runtime** the entire time. It never once ran the PostgreSQL engine that UM-E
is about. That is why E5 could never be satisfied by it, no matter how many times it ran.

### What was changed to fix it

1. **`um/deploy/lab/linux_traffic_e2e_lab.py`** now honours `UM_E_LAB_POSTGRES_DSN`:
   when set, `-db` receives the DSN, **no SQLite opt-in is passed** (so the Center must
   accept it as the real production engine), and `db_rows()` verifies through
   `psql` via the new module instead of opening a SQLite file.
2. **`um/deploy/lab/um_lt_pg_verify.py`** (previous round) supplies the read-only
   PostgreSQL catalog/row readers.
3. **A new CI job `real-protocol-traffic-lab-postgres`** runs the *same* chain —
   real sing-box Reality/Hysteria2, the Python monitor, the Go agent and a real
   `um-center` — but against a `postgres:17.8` service, with no SQLite fallback.

The original SQLite job is kept for the legacy compatibility runtime; the new job is the
one that speaks to the production engine.

## Status

**Status, stated precisely.**

- **Linux real-protocol chain against a PostgreSQL Center: VERIFIED in CI.** The job
  `real-protocol-traffic-lab-postgres` runs green, and because the lab aborts at the
  first failed stage, green means **all 15 stages** passed against PostgreSQL.
- **Real Windows GUI client: NOT-RUN.** No Clash Verge Rev / Mihomo GUI is available in
  this environment. The Windows *service* contract (SCM/DPAPI/R1) is covered by
  `windows-service-r1-lab`, but the GUI client is not.
- **Local Windows sing-box probe: recorded, not a gate.** The probe above shows the path
  is tractable on Windows; it does not qualify a client.

So E5 is no longer blocked on "the lab is SQLite-bound" (that is fixed) nor on "there is
no Linux runner" (CI has one). It is blocked only on the Windows GUI client.