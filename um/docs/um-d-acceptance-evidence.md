# UM-D acceptance evidence

Branch: `codex/um-d-monitoring-web` (Draft PR, `Refs #127`). Base `main`:
`30ae642f8bab522353c11b6832af6d75bcbe7589` (tree `dfd14bda`, 10/10 workflows
green). This evidence was produced locally against the real SQLite store, the
real Web handler and a real Chromium browser. Production/edge deployment remains
a HOLD and is not claimed.

## D1 — information architecture + design system

- `um/web/DESIGN_SYSTEM.md`: IA, URL scope contract, token set, density,
  closed status vocabularies, component inventory, interaction rules,
  accessibility and performance budgets.
- `um/web/src/styles/tokens.css`: dark + light + OS preference tokens.
- `um/web/src/assets/main.css`: token-driven primitives (panels, buttons, forms,
  dense tables, dialogs/drawers/toasts, empty/error/skeleton states, wall,
  timeline, route distributions).
- `um/web/src/components/ds/*` + `charts/TimeSeriesChart.vue`.
- Full shell `um/web/src/components/AppShell.vue`: collapsible nav, event
  switcher, global time (presets/custom), Live/Historical, cadence + manual
  refresh, UTC/local, theme, role badge, notifications, event-scope footer,
  breadcrumbs via page headers, mobile overlay nav.
- Evidence: `um-d-overview.png`, `um-d-overview-light.png`,
  `um-d-node-detail.png`, `um-d-windows-wall.png`, `um-d-topology.png`,
  `um-d-timeline.png`, `um-d-management.png`, `um-d-system.png`,
  `um-d-viewer-scoped.png` (`um/web/test-results/`, not committed).

## D2 — monitoring query API

- `um/internal/store/monitoring.go`: bounded, event-scoped read queries; no
  writes; ≤500 nodes, ≤600 chart points, ≤500 timeline rows, 30-day range,
  7-day gap derivation, ≤1 MiB snapshot bodies.
- Schema v15 (additive indexes only): see `um/docs/um-d-monitoring-web.md` §2.
- `um/internal/monitoring/*`: service, closed DTOs, strict parsers, derived
  gap/epoch/timeline aggregation, OpenAPI/DTO consistency tests.
- `um/internal/web/monitoring_handlers.go`: GET-only, session required, exact
  parameter allow-list, 400/401/403/404/405/503 mapping, denial audited.
- `um/docs/um-c-auth-api.openapi.json`: `monitoring` tag, 7 routes, 14 schemas.
- Tests: `go test ./internal/monitoring ./internal/store ./internal/web`
  (includes RBAC/event-scope negative tests, bounds tests, payload-leak checks,
  schema-version migration test).

## D3 — event overview + VPS nodes

- `EventOverviewView.vue`: node class/derived-status totals, per-source
  availability, service/protocol aggregates, traffic availability/freshness,
  separate Windows selected/active distributions, recent events, event metadata.
- `VpsNodesView.vue`: server-filtered inventory (class/status/search), sortable
  bounded table, CPU/memory meters, honest em-dash placeholders.
- Evidence: overview + node detail screenshots; E2E tests
  `overview renders honest monitoring aggregates…`,
  `VPS node inventory and detail charts render bounded data`.

## D4 — Windows wall

- `WindowsWallView.vue`: wall/table modes, selection vs active-connection
  tokens, mismatch/route-unbound/source-unavailable flags, drawer detail of the
  six frozen tokens, fullscreen wall, no fabricated Windows metrics.
- E2E: `Windows wall shows the selection/active mismatch and fullscreen mode`.

## D5 — global time, linked charts, history, timeline

- `useMonitoringScope.ts`: live mode advances the window only on refresh ticks;
  historical mode freezes it; URL carries the scope on monitoring routes.
- `charts/TimeSeriesChart.vue`: uPlot, shared sync key (crosshair + drag zoom),
  nulls break lines, `reset_before` markers, event annotation lines, reset zoom.
- Node detail: CPU %, NIC throughput (bytes/s from cumulative counters), memory,
  active connections, per-node event markers, config history.
- `TimelineView.vue`: recorded vs derived filter, day grouping, source labels,
  900 s observation-gap derivation surfaced as `derived:true`.
- E2E: time preset/custom/UTC/refresh, node charts (≥3 uPlot canvases),
  timeline derived-only filter.

## D6 — full management UI

- `ManageEventsView.vue`: catalog, create (UUIDv4 or server-generated),
  rename, archive, purge preview → type-to-confirm phrase → durable status poll.
- `ManageEventDetailView.vue`: nodes (revoke, alias), one-time enrollment tokens
  (plaintext shown once, copy, revoke), node config (seven source switches,
  cadence, expected inbounds, effective-dated history), immutable route mapping
  versions (future/present effective time, version N+1, token targets), aliases.
- `SystemView.vue`: health, retention state/timeline/runs + run-now, capacity
  counts vs quotas + planning basis, audit list, ledger hash-chain verification.
- Existing `AdminUsersView` retained; shell role gating only hides, never
  authorizes.
- E2E: token dialog + config update, alias XSS-safety, system/ledger.

## D7 — performance, security, browser acceptance

### Automated tests

| Suite | Command | Result |
| --- | --- | --- |
| Go full suite | `go test ./...` | pass (all packages; includes schema v15) |
| Frontend unit | `npm test` (Vitest) | 116 tests pass (12 files) |
| Frontend types | `npm run typecheck` | pass |
| Production build | `npm run build` | pass; initial JS ≈155 kB (58 kB gzip), node-detail chart chunk ≈72 kB |
| Browser acceptance | `npx playwright test` (fresh lab harness) | **24/24 pass** (9 auth + 15 UM-D monitoring) |

### Performance (opt-in real-SQLite test)

`UM_D_PERF=1 go test ./internal/monitoring -run TestMonitoringPerformance -v`
seeds 150 nodes (100 Linux / 50 Windows), one event, 30 days of 900 s metric
buckets per Linux node and measures the bounded queries:

Measured on the local Windows development host (SQLite WAL, single connection,
150 nodes / 100 Linux nodes × 30 days of 900 s buckets). 5 iterations per query:

| Query | p50 | p95 | Max response |
| --- | --- | --- | --- |
| overview (150 nodes, 30-day window) | 1.8 ms | 3.0 ms | 1.8 kB |
| nodes page (150 rows) | 2.2 ms | 2.7 ms | 144 kB |
| node detail | 0.0 ms | 0.6 ms | 1.8 kB |
| metrics history 30 d @ ≤600 points (4320 s bucket) | 254.2 ms | 254.4 ms | 232 kB |
| timeline 30 d (500 rows) | 1.8 ms | 2.1 ms | 86 B* |
| windows wall (50 terminals) | 1.6 ms | 2.1 ms | 27 kB |
| topology (50 terminals) | 2.5 ms | 2.7 ms | 30 kB |

\* the seeded event has no agent events/config/mapping changes, so the bounded
timeline query returns an empty page; the 30-day scan itself is index-backed and
bounded to 500 rows.

Query plan for the 30-day metric history:

```
SEARCH report_metrics USING COVERING INDEX idx_report_metrics_node_collected
  (node_id=? AND collected_at>? AND collected_at<?)
```

The 252 ms figure is the cost of grouping 2,880 buckets per Linux node into at
most 600 chart points (100 nodes × 2,880 reports seeded) with the window
function; it is the only query above 10 ms and stays well inside the 1.5 s p95
budget. All responses are far below the 4 MiB cap.

Also asserted: every response ≤4 MiB, chart points ≤600, and the 30-day metrics
query plan uses `idx_report_metrics_node_collected` (schema v15).

### Security regressions covered

- unauthenticated and sessionless monitoring reads → 401; synthetic local B4
  bearer cannot authenticate the browser Web plane;
- viewer/event_admin out-of-scope event on every monitoring route → 403; a node
  of another event → 404; no frontend-only filtering (server-side SQL scope);
- viewer mutation attempt → 403; viewer management route guard → `/403`;
- event switch/logout/session-expiry hard-reset the query cache and abort
  in-flight requests (unit-tested + E2E logout 401 check);
- XSS: alias content renders as inert text (no dialog fired); CSP stays
  `default-src 'self'`, `script-src 'self'`, no `unsafe-inline`;
- unknown/duplicate query parameters → 400; invalid ids/ranges/limits → 400;
  POST → 405; unknown subpath → 404;
- monitoring responses never contain raw bodies/signatures/keys
  (payload-leak assertions in `um/internal/web/monitoring_test.go`).

### Browser flows (24 tests, single worker, real Chromium)

Beyond the 9 existing UM-C auth/RBAC/session/account flows: 15 UM-D flows listed
in `um/web/tests/e2e/README.md`. Screenshots are deterministic full-page PNGs in
`um/web/test-results/um-d-*.png` (not committed).

## Boundaries restated

`singbox_api` DISABLED / P1-10 FAIL / NOT PROVEN; PRODUCTION HOLD; R1 HOLD;
UM-F DEFERRED; UM-E capacity “report only” (≈16.6 GiB estimate vs 5 GiB planning
basis, not a PASS); no production resources touched; frozen rev-5/6/7 contracts
and source-authorization rules unchanged; no auto-merge or direct `main` write.
