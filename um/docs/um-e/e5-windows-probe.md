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

One more honest detail: the lab in CI has been observed to fail intermittently with
`STAGE FAILED: singbox-reset (timed out after 30.0s waiting for post-restart traffic to
be banked)`, i.e. a **timing-sensitive** real-traffic assertion. That is a property of
the lab itself, not of the Center; it does not affect the Center-side protocol
correctness, which is covered separately.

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

## Status

**E5 remains NOT-RUN**, for two environment reasons (no Linux runner; no real Windows
GUI client) plus one unfinished port (lab assertions are SQLite-bound). This is recorded
rather than papered over: the probe above proves the path is *tractable* on Windows,
but it does not make the gate pass.