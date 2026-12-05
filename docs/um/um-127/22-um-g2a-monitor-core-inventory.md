# UM-G2-A §4 — Monitor core source survey and migration responsibility matrix

**Date:** 2026-12-05
**Baseline:** `main = 4a84b797` (tree `686d72be`), `monitor-v2/VERSION = 0.10.0`
**Branch:** `codex/um-g2a-monitor-core` — Draft PR, Refs #127
**Status:** survey complete; G2-A implementation recorded in
[23-um-g2a-monitor-core-qualification.md](23-um-g2a-monitor-core-qualification.md)

This document is the §4 deliverable: what `monitor-v2` actually is, measured rather
than assumed, and which parts of it the Go Monitor Core takes responsibility for in
G2-A, which wait for G2-B, which stay where they are, and which become deletion
candidates at UM-H.

It is a survey, not an authorization. Nothing here changes a wire contract, a
retention number, a security boundary or a deployment default. **Production remains
on HOLD; `singbox_api` remains DISABLED; the Go Monitor is not published, not
installed, and not switched over.**

---

## 1. Method

Every file under `monitor-v2/` was read, not merely grepped. The counts below come
from the working tree, not from documentation, because the two disagree in places
(the `README` describes the intended shape; the code is the oracle for behaviour).

- **70 Python files, 26,675 lines** in `monitor-v2/`.
- Go side, for scale: **14,898 lines of code + 7,212 lines of test = 22,110** across
  the eleven `um/internal/monitorcore/*` packages.
- The Python implementation is the **behaviour oracle** for this round. Where Go and
  Python disagree, Python wins unless the difference is a recorded defect — and a
  defect is never silently "fixed" into the Go contract either (§14 of the GOAL).

---

## 2. Inventory

Line counts are the file's own, including comments and docstrings.

### 2.1 Wire transport — `api_bridge/` (620 lines)

| File | Lines | Responsibility |
| --- | --- | --- |
| `proto_wire.py` | 256 | Protobuf wire encode/decode for the two messages the collector reads (`StartedService`, `Connections`-family) |
| `grpc_web.py` | 297 | gRPC-Web framing over loopback HTTP: envelope, 5-byte frame prefix, trailers, `grpc-status` |
| `singbox_stream.py` | 67 | The one call the Monitor makes: `SubscribeConnections`, with reconnect and cancellation |

This is the floor of everything else: the collector cannot be tested without it, and
it is the boundary at which "do not change rev-5/rev-6/rev-7 wire contract" is
enforced. Go counterpart: `um/internal/monitorcore/wire`.

### 2.2 Collector and lifecycle tracker — `collector.py` (1,012), `web/broker.py` (373)

| Symbol | Lines | Responsibility |
| --- | --- | --- |
| `Tracker` (`collector.py:264`) | ~590 | Connection identity, reset/NEW/UPDATE/CLOSED/ABANDONED, closed replay, banked ids, lower-bound and authoritative-total handling, TTL and bounded caches |
| `Collector` (`collector.py:854`) | ~90 | The single gRPC-Web client, reconnect, secret handling, redaction |
| `SnapshotBroker` (`web/broker.py:114`) | ~260 | One publisher thread, immutable snapshot, bounded subscribers, freshness/staleness projection, optional health file |

Go counterparts: `tracker` (1,165), `collector` (330), `broker` (575).

### 2.3 History store — `web/incident_history.py` (3,361)

The largest single file, and the one with the most contract surface: schema **v5**,
`history.sqlite3` under `data_dir/diagnostics`, timeline samples, device/protocol
state, journal events/runs/audit, continuity state, network-probe samples, incident
records, markers, host/resource evidence, remote evidence. Go counterpart:
`history` (1,490).

### 2.4 Journal reader — `journal_reader/` (2,041)

| File | Lines | Responsibility |
| --- | --- | --- |
| `reader.py` | 778 | Source discovery, cursor advance, terminal sequence, exchange format, ingest transaction |
| `state.py` | 337 | Continuity state: unavailable / degraded / no-new-data / terminal-frozen |
| `ingest_contract.py` | 173 | The exchange document contract and its refusals |
| `schema.py` | 154 | Field-level validation of one exchange |
| `fingerprint.py` | 150 | HMAC and duplicate suppression |
| `classifier.py` | 126 | Journal event classification vocabulary |
| `eligibility.py` | 93 | Which source directories may be read at all |
| `normalize.py`, `cursor.py`, `journal_time.py`, `codes.py` | 217 | Normalisation, cursor type, time parsing, refusal codes |

Go counterpart: `journal` (3,375 — the largest Go package, because every refusal
code is a distinct named path).

### 2.5 Network probes — `diagnostics/` (1,195)

| File | Lines | Responsibility |
| --- | --- | --- |
| `network_probes.py` | 813 | The four probe slots (dns / https / udp / egress), deadlines, result schema, error vocabulary |
| `probe_scheduler.py` | 369 | Opt-in target file, cadence, DARK default, persistence into history |

Go counterpart: `probe` (1,961).

### 2.6 Resource sampling — `web/host_evidence.py` (367)

The isolated evidence plane: its own SQLite file (`data_dir/host-evidence/host.sqlite3`,
`user_version = 1`), own reader, own retention, own failure mode. Go counterpart:
`resource` (1,619).

### 2.7 Incident engine — `web/incident_classifier.py` (1,304), `incident_runtime.py` (683), `incident_presenter.py` (490)

Classifier (pure, vocabulary-closed), the scanner that is its only runtime consumer,
and the presentation layer. Go counterpart: `incident` (2,044) for the classifier;
the scanner and presenter are G2-B.

### 2.8 UM-LT restricted traffic export — `export/` (816)

| File | Lines | Responsibility |
| --- | --- | --- |
| `contract.py` | 451 | Schema identity, `monitor_export` document, inbound cap (8), 64 KiB bound, source epoch, lower-bound and rate semantics |
| `writer.py` | 331 | Atomic replace, file fsync, directory fsync, permission model |

Go counterpart: `export` (939).

### 2.9 Web layer, auth and management — `web/` (remaining ≈ 6,100)

`server.py` (2,831) is the router and the entire auth gate; `auth.py` (433) is
password/TOTP/session/step-up/CSRF; `e3_broker.py` (439) + `e3rpc.py` (186) are the
privileged management RPC surface; `remote_ingest.py` (499) + `remote_store.py` (513)
+ `remote_registry.py` (352) are the remote-probe ingest plane; `access.py`,
`recovery.py`, `storage.py`, `canonical_names.py`, `p6_bundle.py`,
`p6_windows_bundle.py`, `quality_distribution.py` are the artifact/distribution
plane.

**None of this is G2-A.** It is the whole of G2-B, and it is the reason the cutover
cannot be a single step.

### 2.10 Retained, not migrated

| Path | Lines | Why it stays |
| --- | --- | --- |
| `mihomo/` | 2,523 | The Mihomo monitoring plane, a different data source with its own contract. Not part of the Go Monitor Core's oracle, not in G2-A scope, not a deletion candidate at UM-H until a separate authorization |
| `remote_probe/` | 4,300 | The probe **agent** that runs on probe hosts. It is a separate runtime on separate machines; the Monitor only ingests its output |
| `lifecycle_gate.py` | 481 | A CLI acceptance gate over a snapshot. It is a *consumer* of the projection, useful precisely because it is an independent implementation; migrating it would remove that independence |
| `p6_artifact.py`, `p6_distribution.py` | 447 | Release-artifact builders, not runtime |
| `deploy/` | 75 | Packaging |
| `webapp.py` | 414 | Process wiring. Replaced in G2-B by the Go entry point; until then it is the only thing that starts anything |

---

## 3. Runtime dependency graph

Measured from `webapp.py` (the only entry point):

```
webapp.main
 ├── Collector(url, interval, secret, closed_ttl)      → api_bridge → sing-box service.api (loopback)
 ├── IncidentHistory(data_dir/diagnostics)             → history.sqlite3  (schema v5)
 ├── ProbeScheduler(history)       [own thread, DARK] → network probes → history
 ├── IncidentScanner(history)      [own thread]       → classifier → history
 ├── SnapshotBroker(collector, poll, health_file, history, traffic_export_writer)  [own thread]
 │    └── traffic_export_writer    [own thread]       → /run/singbox-monitor-export/traffic.json
 ├── HostEvidence(data_dir)        [own thread]       → host-evidence/host.sqlite3  (v1)
 ├── RemoteIngest(data_dir)        [optional, DARK]   → remote-probes.sqlite3       (v1)
 ├── AuthStore(data_dir)
 └── MonitorWebApp(...) → server.serve_forever()      → 21 /api/v1 paths + ingest + 8 artifact routes
```

Two properties of this graph matter for the port and are preserved:

1. **The publisher never waits for a consumer.** Probe cadence, a wedged export
   writer, a slow history write and a broken evidence plane are all off the
   collector's path. In Go this is the broker's bounded subscriber queues plus
   `context` cancellation, not a shared mutex.
2. **Every optional plane fails closed into a vocabulary, not into an exception.**
   The evidence plane reports `disabled`/`recording`/`unavailable`; the probe plane
   reports `DARK`; the ingest plane answers a plain 404 when unconfigured.

---

## 4. Storage schema inventory

| Store | Path | Version marker | Owner in G2-A |
| --- | --- | --- | --- |
| History | `data_dir/diagnostics/history.sqlite3` | `SCHEMA_VERSION = 5` (`incident_history.py:166`) | `history` |
| Host evidence | `data_dir/host-evidence/host.sqlite3` | `PRAGMA user_version = 1` | `resource` |
| Remote probes | `data_dir/remote-probes.sqlite3` | `PRAGMA user_version = 1` | G2-B (HTTP plane) |
| Broker health file | operator-supplied path | `schema_version = 1` (`broker.py:63`) | `broker` |
| Traffic export | operator-supplied path (`/run/singbox-monitor-export/traffic.json`) | `schema_version = 1` (`export/contract.py:42`) | `export` |

The history database is the only one with a **migration ladder**: five schema
versions, each of which must still open. The other four are exact-match, fail-closed
formats — a version they do not recognise is refused, never migrated.

**No migration is executed against a real production database in this round.** The
ladder is exercised on generated databases only.

---

## 5. API projection inventory

21 distinct `/api/v1` paths plus the machine ingest route, plus 8 privileged
client-artifact routes. Grouped by the projection each one reads:

| Group | Paths | Reads |
| --- | --- | --- |
| Snapshot / stream | `/snapshot`, `/stream` | broker snapshot (immutable, versioned) |
| Session / auth | `/session`, `/login`, `/logout`, `/password`, `/step-up`, `/session/activity`, `/recovery`, `/recovery/rotate` | auth store |
| Whitelist | `/whitelist`, `/whitelist/remove` | auth store |
| Timeline / clients | `/clients`, `/clients/convergence`, `/diagnostics/timeline`, `/clients/export` | history + tracker projection |
| Incidents | `/incidents`, `/incidents/rearm`, `/evidence`, `/markers` | history + classifier + evidence planes |
| Management | `/management/status` | E3 RPC |
| Machine ingest | `/api/v1/remote-probes/ingest` | remote ingest plane (DARK by default) |
| Artifacts | `/clients/{bundle,windows,windows-bundle,quality-bundle}`, `/clients/probes/{list,enroll,revoke,resume}` | distribution plane + registry |

G2-A defines the **data** each of these reads, as stable internal Go interfaces, and
builds none of the routing, authentication or serialization. That is deliberate: a
second HTTP surface would be a second auth surface.

---

## 6. External consumer inventory

| Consumer | Consumes | Contract that must not move |
| --- | --- | --- |
| Go Agent (rev-7) | `/run/singbox-monitor-export/traffic.json` | schema identity/version, `monitor_export`, `source_epoch`, ≤8 inbounds, 64 KiB, null-vs-zero, B/s and bit/s units |
| HA-UI / browser | the 21 `/api/v1` paths | G2-B; not touched this round |
| Probe agents (`remote_probe/`) | `/api/v1/remote-probes/ingest` | G2-B; not touched this round |
| Operator tooling (`lifecycle_gate.py`) | snapshot document | unchanged |
| Center | nothing new | G2-A adds no Center traffic beyond the existing smoke path |

The **only** consumer whose contract G2-A is responsible for is the first one, and it
is verified against the real Go Agent rather than against a description of it.

---

## 7. Security boundary inventory

| Boundary | Where it is enforced | G2-A treatment |
| --- | --- | --- |
| Loopback-only collection | collector URL + `--listen` default | preserved; no new listener |
| Service API secret | `resolve_secret(secret_file)`, never argv | preserved; Go reads the same file, never a flag |
| Private state root | `0600` file / `0700` directory, no symlink adoption, `nlink == 1` | preserved (`path_posix.go`), with an explicit POSIX-only narrowing on Windows |
| Export directory | dedicated group, non-root owner, `2750`/`0640`, no extra ACL, atomic replace | preserved (`export`) |
| sboxweb access | journal exchange directory permissions | **not widened**; the Go reader reads what the Python reader reads |
| Probe egress | opt-in target file; no targets means no packets | preserved; DARK default, zero I/O when unconfigured |
| Privileged mutation | E3 broker / `um-config-txn` | **not touched**; the Monitor takes no new root, no config-write permission, no `config.lock` |

---

## 8. Migration responsibility matrix

**A — migrated in G2-A.** **B — G2-B.** **C — retained tooling.** **D — UM-H
deletion candidate** (after cutover and the rollback window).

| Module | Class | Go package | Note |
| --- | --- | --- | --- |
| `api_bridge/*` | A | `wire` | gRPC-Web framing, protobuf, trailers, cancellation |
| `collector.py::Tracker` | A | `tracker` | identity = API user + inbound tag + API id; source IP is not identity |
| `collector.py::Collector` | A | `collector` | one client, reconnect, bounded |
| `web/broker.py::SnapshotBroker` | A | `broker` | single publisher, immutable snapshot, bounded subscribers |
| `web/incident_history.py` | A | `history` | schema v5 read/write, retention, bounded queries |
| `journal_reader/*` | A | `journal` | core logic + Monitor-side consumption; service cutover is B |
| `diagnostics/*` | A | `probe` | DARK default, four slots, error vocabulary |
| `web/host_evidence.py` | A | `resource` | isolated plane |
| `web/incident_classifier.py` | A | `incident` | pure, closed vocabulary, fail-closed |
| `export/*` | A | `export` | restricted traffic export |
| `web/server.py` | B | — | router, 21 paths, framing, 64 KiB ceiling |
| `web/auth.py`, `access.py`, `recovery.py` | B | — | password/TOTP/session/step-up/CSRF/whitelist |
| `web/e3_broker.py`, `e3rpc.py` | B | — | privileged management RPC |
| `web/remote_ingest.py`, `remote_store.py`, `remote_registry.py` | B | — | machine-authenticated ingest |
| `web/p6_bundle.py`, `p6_windows_bundle.py`, `quality_distribution.py` | B | — | artifact distribution |
| `web/incident_runtime.py`, `incident_presenter.py`, `incident_remote.py` | B | — | scanner thread + presentation |
| `web/static/` | B | — | frontend |
| `lifecycle_gate.py` | C | — | independent CLI acceptance gate |
| `p6_artifact.py`, `p6_distribution.py` | C | — | release builders |
| `mihomo/*` | C | — | different data source, separate authorization |
| `remote_probe/*` | C | — | agent runtime on probe hosts |
| `deploy/*`, `webapp.py` | C → B | — | packaging and wiring; wiring is replaced in B |
| Python `A` modules, after cutover | D | — | deletion only at UM-H, with the Python oracle retired by a separate decision |

**Nothing in class D is deleted in this round.** The Python implementation remains
the oracle, and §18 of the GOAL explicitly requires the existing Python Monitor CI to
keep running — a Go test suite is not a substitute for it.

---

## 9. What G2-A built, measured

| Package | Code | Test | Corpus |
| --- | --- | --- | --- |
| `wire` | 998 | 661 | 28 KB |
| `pyval` | 402 | 209 | — |
| `collector` | 330 | 278 | — |
| `tracker` | 1,165 | 300 | 56 KB |
| `broker` | 575 | 370 | — |
| `history` | 1,490 | 917 | 28 KB |
| `journal` | 3,375 | 1,084 | 500 KB |
| `probe` | 1,961 | 1,220 | 344 KB |
| `resource` | 1,619 | 1,216 | 552 KB |
| `incident` | 2,044 | 497 | 1.3 MB |
| `export` | 939 | 460 | 40 KB |
| **Total** | **14,898** | **7,212** | **2.8 MB** |

The corpus is generated by **driving the oracle**, not by writing down expected
values: each generator imports the shipped Python module, exercises it through its
own injectable seams, and records what it produced together with the `sha256` of
every source it imported. The Go test refuses to run against a corpus whose
provenance digests no longer match, and a second test re-runs the generator and
requires byte equality — so a hand-edited golden cannot pass.

---

## 10. Recorded deviations and open items

| # | Item | Status |
| --- | --- | --- |
| D1 | Python's `ipaddress.is_global` is not "not private": it has a `_public_network` (RFC 6598 `100.64.0.0/10`) and a `_private_networks_exceptions` list, and it delegates IPv4-mapped addresses to the embedded IPv4 | **replicated exactly**, with the tables exported from the interpreter rather than rebuilt from memory |
| D2 | Python `\d`/`\s`/`lower()` are Unicode-aware; Go's are not | replaced by `\p{Nd}` / explicit classes / `pyLower`; the one divergence (`U+0130`) is special-cased |
| D3 | The probe result schema is **not uniform**: the egress slot always carries `ip` (null on failure), the other three never do | kept as two distinct types; unifying them would silently change the document |
| D4 | `destination_specific` exists in the incident vocabulary but is structurally unreachable in schema v3 | kept in the vocabulary, refused at `seal`; not removed |
| D5 | Non-string `device`/`inbound` keys in evidence rows are refused by Go and tolerated by Python (Python accepts an int as a dict key) | **deliberate narrowing**, documented in `evidence.go`, tested |
| D6 | WAL is not adopted for the history store | not changed this round; the durability contract stays `journal_mode=DELETE` + `synchronous=FULL` |
| D7 | Windows does not approximate the POSIX mode/owner checks on the evidence store | deliberate: synthetic permission bits are meaningless, and an always-true check is worse than an honest absence |
| D8 | Capacity gates `G1A-C1..C3` (UM-E) remain open | carried forward to Final Release; not closed, not re-scoped |

---

## 11. What G2-B will need from G2-A

The Go Core exposes these as stable internal interfaces, so G2-B can wire HTTP
without reopening any of the behaviour above:

1. `broker.Subscribe` — bounded subscriber with a `context`, returning immutable
   snapshots with a version and a freshness projection.
2. `history.Open` / bounded window queries — the projection the timeline, clients,
   incidents and evidence routes read.
3. `incident.Detect` / `Classify` — a pure function over an evidence document.
4. `journal.Reader` — cursor advance and continuity state, with the refusal codes the
   status endpoint must surface.
5. `probe` — scheduler state (`DARK` vs armed) for the diagnostics view.
6. `resource.Sampler` — `Evidence(incidentID, start, end)` and the three-valued
   collection status.
7. `export.Writer` — the writer thread's lifecycle, so the entry point can start it
   before the publisher exactly as `webapp.py` does today.

No HTTP handler, no authentication primitive and no serialization decision is made
here. G2-B owns all three.
