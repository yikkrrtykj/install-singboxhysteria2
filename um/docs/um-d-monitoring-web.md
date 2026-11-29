# UM-D — unified monitoring web platform

Status: implementation on `codex/um-d-monitoring-web` (Draft PR). This document
describes the delivered architecture, its hard boundaries and how to run it. The
acceptance matrix and measured results are in
`um/docs/um-d-acceptance-evidence.md`; the UI contract is
`um/web/DESIGN_SYSTEM.md`.

## 1. Scope

UM-D turns the already-completed UM-C authentication/RBAC plane and the
B1/B2/B4/UM-LT telemetry layer into one operational console:

- event overview, Linux VPS inventory + node detail with linked charts,
  Windows terminal wall, logical A/B association, incident timeline;
- full management UI over the existing B4 admin API (events, enrollment
  tokens, node config, route mappings, aliases, purge, users, system);
- a bounded read-only monitoring API on the Web plane.

It adds **no new telemetry source, no new persistence semantics and no new data
collection**. All numbers come from the existing frozen rev-5/rev-6/rev-7
contracts and the existing SQLite tables.

## 2. Architecture

```
browser (Vue 3 + TS + uPlot, dist served by Go)
   │  Cloudflare Access JWT (edge) + HttpOnly UM-C session cookie
   ▼
Web plane (um/internal/web)
   ├── /api/v1/*        existing B4 admin bridge (management service)
   ├── /web/api/users   existing UM-C user admin
   ├── /web/api/traffic existing bounded rev-7 traffic reads
   └── /web/api/monitoring/*  UM-D read-only monitoring (new)
          │
          ▼
monitoring.Service (um/internal/monitoring, new)
   ├── principal/event-scope authorization (platform_admin global, others scoped)
   ├── strict query validation + hard bounds (range, points, rows)
   ├── frozen-body parsing into closed display DTOs (no raw bodies)
   └── bounded store queries
          │
          ▼
store (um/internal/store, existing schema v15)
   nodes / node_latest / snapshots / report_metrics / report_events /
   node_configs / node_config_history / route_mapping_versions /
   traffic_observation_* / admin_audit
```

### Store read layer (`um/internal/store/monitoring.go`)

Event-scoped, bounded, stable-ordered queries; one query per concern; no writes:

- `ListMonitoringNodes` (≤500 rows, LEFT JOIN latest snapshot/config/alias),
- `MonitoringLatestSnapshots` (≤1 MiB stored body, parsed server-side),
- `MonitoringMetricHistory` (window ≤30 d, server-chosen bucket so points ≤600;
  `ROW_NUMBER()` picks one report per bucket with the additive index),
- `MonitoringEventRows`, `MonitoringConfigChanges`, `MonitoringEpochResets`,
  `MonitoringMappingChanges` (each bounded),
- `MonitoringObservationGaps` (900 s bucket derivation, window ≤7 d, bounded).

Schema v15 is an additive index-only read migration; schema v17 recreates the
`traffic_history_view` (DROP/CREATE VIEW only) to expose the producer's real
`rate_window_seconds` (NULL for older bucket rows). No data rewrite and no
storage semantics change:

```
v15: idx_report_metrics_node_collected(node_id, collected_at)
     idx_report_metrics_event_collected(event_id, collected_at)
     idx_snapshots_node_collected(node_id, collected_at)
     idx_report_events_event_at(event_id, event_at)
     idx_node_config_history_event_effective(event_id, effective_from DESC)
v16: reserved no-op only (never released; keeps migration versions contiguous)
v17: traffic_history_view + rate_window_seconds (raw rows: report-level real
     value; bucket rows: NULL = genuinely unknown)
```

Historical reads (`MonitoringSnapshotAsOf`, `MonitoringLatestSnapshotsAsOf`,
`MonitoringCounterEpochs`) never return observations later than the requested
instant; counter-epoch transitions are derived from the snapshot stream because
the rev-6 metrics report does not carry `counter_epoch`.

### Service (`um/internal/monitoring`)

Bounded DTO aggregation with explicit honest-data rules:

- derived node status is delegated to `management.DeriveNodeStatus` (one rule);
- snapshot bodies are parsed into a closed projection; raw `payload_json`,
  signatures, keys, tokens and credentials never reach the browser;
- Windows `selection` and `active_connections` stay separate distributions; a
  mismatch is only claimed when both observations are available and active > 0;
- topology resolves the immutable route-mapping version **at the requested
  instant**, so historical windows are not reinterpreted with a current mapping;
  the selection and active-connection claims are resolved independently at their
  own `sampled_at` (they may span a mapping change), and nodes that did not
  exist/were revoked at that instant are reported unavailable instead of using
  current state;
- node detail (with `existed_at` for pre-registration/revocation), Windows wall
  and topology accept `at`; overview exposes `as_of` and `coverage_basis`
  (`current_window` / `as_of`) while node status totals are labelled current
  state; historical protocol-traffic cards use bounded history rows ending at
  the requested instant;
- timeline merges recorded rows and marks derived items (`derived:true`) with a
  closed `source` token; gaps are bucket-resolution, never an exact outage time;
- traffic returns availability/freshness/coverage only — no lower-bound byte
  totals are summed anywhere in the console.

### Web plane (`um/internal/web/monitoring_handlers.go`)

GET-only routes, active-session required, exact query allow-list (unknown or
duplicated parameter → 400), ids validated, errors mapped to the frozen closed
vocabulary:

```
GET /web/api/monitoring/overview?event_id&from&to
GET /web/api/monitoring/nodes?event_id&class&status&search&limit&offset
GET /web/api/monitoring/nodes/{node_id}?event_id
GET /web/api/monitoring/nodes/{node_id}/metrics?event_id&from&to&step
GET /web/api/monitoring/windows?event_id&status&search&limit&offset
GET /web/api/monitoring/topology?event_id&at
GET /web/api/monitoring/timeline?event_id&from&to&limit
```

RBAC/event scope is resolved server-side into SQL (`TrafficEventScope`-style:
platform_admin global, others `Principal.AllowedEvents()`, empty scope matches
nothing). Out-of-scope explicit event → 403; missing event → 404; never a
frontend-only filter. Denied monitoring reads are audited.

The OpenAPI contract is `um/docs/um-c-auth-api.openapi.json` (`monitoring` tag,
14 schemas). `um/internal/monitoring/openapi_test.go` enforces route inventory,
`$ref` resolution and DTO field parity.

### Frontend (`um/web`)

- Vue 3 + TypeScript + Pinia + Vue Router, **uPlot** as the only chart library,
  no runtime Node.js (built `dist` served by the Go Web plane).
- One token-driven design system (`src/styles/tokens.css`, `DESIGN_SYSTEM.md`);
  every conversion goes through tested formatters (`src/utils/format.ts`).
- Route-level code splitting: initial authenticated bundle ≈155 kB
  (58 kB gzip); uPlot/node-detail chunk ≈72 kB loaded only on node detail.
- Cache/abort layer (`src/api/query.ts`): TTL + de-dup + bounded queue and
  concurrency, per-request timeout, generation-bound results, queue cancellation,
  force-refresh supersession, and hard `resetScope()` on event switch / logout /
  session expiry / role change. `useQuery` clears reactive page state on reset
  and never writes a late/aborted/other-scope response; protected requests are
  not re-issued after logout/expiry.
- Protocol traffic UI (`components/traffic/*`, `utils/traffic.ts`): typed
  `/web/api/traffic/latest|history` consumption, B/s formatting, lower-bound
  (`≥`) labels, per-inbound selector, epoch/gap-aware linked charts, stale/
  unavailable handling, and event-level aggregation only when sampling window,
  quality, freshness and observation time are compatible.
- Global scope in the URL only on monitoring routes; management/account URLs
  stay canonical.
- CSP is unchanged (`default-src 'self'`, `script-src 'self'`,
  `connect-src 'self'`, no `unsafe-inline`); only local assets are loaded.

## 3. Runbook

Build and serve (the production Web plane already serves `um/web/dist`):

```bash
cd um/web && npm run typecheck && npm test && npm run build
cd .. && go test ./... && go build ./cmd/um-center
# the Web listener serves web/dist; no Node.js at runtime
```

Real-browser lab (synthetic Access JWKS + loopback TLS + deterministic clock,
never a real Cloudflare/DNS/certificate/paid resource):

```bash
cd um
go build -o /tmp/um-c-e2e ./cmd/um-c-e2e
(cd web && npm run build)
/tmp/um-c-e2e -listen 127.0.0.1:18443 -static web/dist     # copy E2E_READY JSON
# export UM_C_E2E_URL / UM_C_E2E_TOKEN / UM_C_E2E_USER / UM_C_E2E_PASSWORD
cd web && npx playwright test          # single worker, sequential files
```

Real-SQLite performance runs (opt-in):

```bash
cd um
UM_D_PERF=1 go test ./internal/monitoring -run TestMonitoringPerformance -v -timeout 20m
# expanded closure dataset: 2 events, 300 nodes, 30 d @900 s, 30 s density subset,
# non-empty timeline, multi-protocol traffic, concurrent queries during ingest:
UM_D_PERF=1 go test ./internal/monitoring -run TestMonitoringPerformanceFull -v -timeout 30m
```

## 4. Hard boundaries (unchanged by this milestone)

- `singbox_api` remains DISABLED / P1-10 FAIL / NOT PROVEN.
- PRODUCTION HOLD, R1 HOLD, UM-F DEFERRED remain in force; no UM-E/F/G1/G2/H
  work is started or claimed.
- No production VPS/SSH/Cloudflare/DNS/certificate/paid resource is touched;
  the browser lab is a loopback self-signed harness.
- No frozen rev-5/6/7 contract, source-authorization audit or revocation
  semantics are modified; schema v15 only adds read indexes.
- UM-E capacity remains unresolved and “report only”: roughly 13.5 GiB rev-5
  worst-case + ≤1.40–3.10 GiB rev-7 traffic ≈16.6 GiB against a 5 GiB planning
  basis. The system page reports counts; it is **not** a capacity PASS.
- No auto-merge, no direct `main` write, no force push, no service/credential
  changes from this milestone.
