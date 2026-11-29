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


---

# UM-D final functional closure (D-F1–D-F8)

This section records the final-closure round on top of the original D1–D7
delivery. Verification values are bound to the final reviewed head recorded at
the end of this document.

## D-F1 — complete Reality/Hysteria2 traffic display — FIXED / VERIFIED

- The console now consumes the existing bounded rev-7 endpoints
  `GET /web/api/traffic/latest` and `GET /web/api/traffic/history` through a
  typed client (`um/web/src/api/traffic.ts`) and pure transforms
  (`um/web/src/utils/traffic.ts`).
- VPS detail (`NodeTrafficPanel.vue`): per-inbound cards (Reality/Hysteria2)
  with current observed uplink/downlink rate in **B/s**, active connections,
  cumulative **lower-bound** bytes labelled `≥`, source epoch, quality,
  exactness, counter scope, sequence, rate window, observation time + age,
  freshness/availability state; inbound selector; deep link `?inbound=`;
  rate and cumulative history charts using the shared linked uPlot wrapper;
  epoch changes and sampling gaps break the line and are annotated; stale values
  are labelled stale and never presented as current-normal; unavailable
  sentinels clear the current value (never 0).
- Event overview (`TrafficOverviewPanel.vue`): per-VPS/per-inbound observed
  lower-bound rates, active connections, coverage (nodes with observation /
  total, fresh/stale/unavailable), and cross-node aggregation **only** when all
  contributing observations are `fresh`/`ok`, quality `lower_bound`, share the
  same `rate_window_seconds` and are sampled within 90 s of each other. When
  blocked, the per-node values and the blocking reason are shown; no event-wide
  total is fabricated. Drilldown: overview → VPS detail → protocol/inbound.
- Unit tests (`src/utils/traffic.spec.ts`, 15): sort/dedupe, epoch break,
  gap break, null-not-zero, cumulative lower bounds, stale/unavailable states,
  aggregation guards, B/s→bit/s unit conversion, bounded query construction.
- Browser tests assert the rendered numbers come from the real API
  (`2.00 KiB/s` / `8.00 KiB/s`, `4.00 KiB/s` on the Hysteria2 node), the epoch
  marker surface and the inbound deep link.

## D-F2 — historical observation + A/B mapping time semantics — FIXED / VERIFIED

- New bounded store reads: `MonitoringSnapshotAsOf`,
  `MonitoringLatestSnapshotsAsOf` and `MonitoringCounterEpochs`; schema **v16**
  adds the additive `idx_snapshots_event_collected(event_id, collected_at)`
  index (no data rewrite, no semantics change).
- Historical pages never fall back to a later/current snapshot:
  `NodeDetail`, `WindowsWall` and `Topology` accept `at`; snapshots are selected
  at-or-before the requested instant; nodes that did not exist / were revoked at
  that instant report `existed_at=false` and unavailable observations instead of
  current state.
- Topology resolves the selection and active-connection claims **independently**
  at their own `sampled_at` (they may span a mapping change), returns
  `selection_mapping_version` / `active_connections_mapping_version`, historical
  `observation_at`/age, and unmapped tokens honestly.
- Overview exposes `as_of` (snapshot panels are as-of the window end) while node
  status totals are explicitly labelled current state in the UI.
- Deterministic real-SQLite/HTTP regression T1–T4
  (`um/internal/web/monitoring_history_test.go`): A-Reality at T1 → mapping v1;
  B-Hysteria2 at T2 → v2; selection sampled at T1 vs active sampled at T3 across
  a mapping change → versions 1/2; node revoked → unavailable afterwards while
  historical-before remains valid; node detail at T1 returns CPU 7.5 (not the
  current 12.5) and pre-observation query returns no snapshot. Browser tests
  repeat T1–T4 through the real API and historical UI (custom window on the
  Windows wall, topology and VPS detail).

## D-F3 — frontend request/cache scope isolation — FIXED / VERIFIED

- `QueryClient` was rebuilt around an explicit generation and lifecycle:
  every request captures the current generation; a hard `resetScope()` bumps the
  generation, cancels queued requests (they never start), aborts in-flight
  requests, clears the cache and notifies mounted consumers. A late response
  from an older generation is rejected before it can be cached or returned even
  if the network layer ignored the abort. `force` refresh aborts the previous
  same-key request; external component signals are merged; each request has a
  timeout (default 20 s); concurrency (4) and queue are bounded.
- `useQuery` clears its reactive page state on reset (`onReset`), binds results
  to request sequence + key + generation, and no longer auto-issues protected
  requests after logout/expiry (that previously raced sign-out and produced 401
  noise). Event/window changes are driven by reactive watch sources after the
  new scope is applied.
- The event switcher no longer bounces back while the scoped catalogue is
  reloading; the catalogue is refreshed on authenticated resets only.
- Logout was hardened: even if the server logout request fails, local session
  state, query cache, page state and URL are cleared and the browser navigates to
  `/login`.
- Unit tests (`src/api/query.spec.ts`, 15): de-dup, TTL, cache bound, in-flight
  abort, queue cancellation, pre-reset late response rejected, force-refresh
  supersession, timeout, component signal, no post-reset auto-fetch, page-state
  clearing, event-switch late response, component disposal.
- Browser test: a delayed event-A overview response is held by a route; the
  operator switches to event B; B renders and the late A response cannot repaint
  A data; switching back reloads A. Logout leaves `/login` and subsequent
  monitoring reads return 401.

## D-F4 — management UI final acceptance — FIXED / VERIFIED

- Real defect found and fixed: enrollment-token status is `unused` (not
  `active`), so the token table previously mislabelled the status and never
  offered a revoke action. The UI now maps `unused/used/revoked/expired`
  correctly and offers revoke for `unused` tokens.
- Browser acceptance covers: event rename/archive, purge preview, expired/invalid
  receipt rejection, type-to-confirm phrase, durable purge status polling to the
  terminal `completed` state, token create (plaintext shown once) + revoke,
  node revoke confirmation, config update with version history, immutable route
  mapping version create + history, retention run, audit/ledger verification,
  CSRF rejection (mutation without token), and cross-event IDOR rejection.
- The 5-minute preview expiry itself is verified deterministically by the
  existing B4 Go test `TestPurgeConfirmationExpiryAndPreviewStateChange` with an
  injected clock; the browser lab verifies the rejection surface and the
  single-use receipt path instead of sleeping for five real minutes.
- Destructive operations run against the isolated lab SQLite database only.

## D-F5 — charts and timeline correctness — FIXED / VERIFIED

- Host NIC counter epochs come from the snapshot stream (metrics reports do not
  carry `counter_epoch`); `MetricsHistory` now returns
  `counter_epoch_changes`, assigns `counter_epoch` per sample, marks the boundary
  as `reset_before` and suppresses cross-epoch rate differencing. Duplicate
  timestamps are collapsed (newest row wins) and out-of-order samples are
  ordered before downstream transforms.
- Protocol traffic `source_epoch` is handled independently in the traffic
  transform (never mixed with the host counter epoch), with epoch/gap breaks and
  markers.
- Unit tests cover epoch-aware NIC rates, duplicate-timestamp non-differencing,
  gap/null rules and unit formatting. Browser tests verify linked charts exist,
  rate values, epoch-marker surface and historical refresh via URL ranges.
- Timeline distinguishes recorded vs derived items, states the 900 s derivation
  precision, never claims a causal root cause, and node jumps now carry the
  relevant historical range (`from=at-900&to=at+900`). Node config history marks
  the version effective at the observed instant (historical) or current latest.
- Web tests assert the snapshot-derived counter epoch appears in the metrics
  response and that a boundary sample is marked as a reset.

## D-F6 — expanded performance acceptance — VERIFIED (bounded scope)

Opt-in real-SQLite test `TestMonitoringPerformanceFull`
(`UM_D_PERF=1`). Scope is explicit and is **not** a full capacity acceptance:
2 events; event A = 100 Linux + 150 Windows nodes, event B = 25 + 25; 100 Linux
nodes × 30 days of 900 s buckets; a 30 s high-density subset (10 nodes × 7 days);
non-empty timeline (120 agent events, config changes, revocations, mapping
changes, rev-7 epochs, derived gaps); multi-protocol Reality+Hysteria2 traffic
across two epochs; 8 concurrent query workers while metrics ingest writes
concurrently; 10–20 iterations per measured query.

Hardware: Windows 11 / amd64, 24 logical CPUs, GOMAXPROCS=24. Results (final run):

| Query | iterations | p50 | p95 | max response | points |
| --- | --- | --- | --- | --- | --- |
| overview-A (250 nodes, 30 d) | 10 | 8.7 ms | 10.5 ms | 8.7 kB | 250 |
| overview-B (50 nodes) | 10 | 0.0 ms | 2.1 ms | 1.6 kB | 50 |
| nodes page (250) | 10 | 3.7 ms | 6.4 ms | 247 kB | 250 |
| node detail | 20 | 0.0 ms | 0.9 ms | 2.5 kB | — |
| metrics 30 d (900 s) | 10 | 443.5 ms | 465.7 ms | 228 kB | 600 |
| metrics 30 s × 7 d | 10 | 246.7 ms | 267.4 ms | 213 kB | 600 |
| timeline 30 d (non-empty) | 10 | 4.1 ms | 5.6 ms | 63 kB | 176 items |
| windows wall (150) | 10 | 3.6 ms | 4.9 ms | 95 kB | 150 |
| topology | 10 | 2.1 ms | 3.6 ms | 105 kB | — |
| concurrent queries during ingest | 160 | 902 ms | 1841 ms | — | 0 errors, 99 writes |

Runtime heap after the run: alloc 2 MiB / heapInUse 4 MiB / sys 28 MiB. Query
plans: metric history uses `idx_report_metrics_node_collected` (covering) and
timeline uses `idx_report_events_event_at` (covering). No unbounded queue,
duplicate request storm, chart leak (browser metrics below) or wide-range query
regression was observed. SQLite serializes reader/writer work on one connection,
which explains the concurrent-with-ingest p95; no errors/timeouts occurred.

## D-F7 — real visual acceptance + artifact — VERIFIED

- The browser suite now captures deterministic full-page screenshots from real
  Chromium at 1920×1080, 2560×1440, 1440×900, 1280×800, 768×900 and 390×844 for
  overview, VPS list, VPS detail (protocol traffic), Windows wall, topology,
  timeline, event management, event detail, system and users; light-theme
  variants for overview/VPS detail/wall/topology; login and TOTP surfaces from an
  anonymous context. Every page/viewport asserts no horizontal page overflow.
- Browser performance metrics (`test-results/visual/browser-performance.json`):
  per page/viewport DOM node count, `.uplot` chart instances, canvas count, JS
  heap where exposed, route render time.
- The CI browser job uploads `um-d-browser-visual-evidence` with the screenshot
  tree, `browser-performance.json`, a `SHA256SUMS` manifest and a `HEAD` file
  containing the exact commit SHA. No credentials, tokens, TOTP secrets or real
  user data appear in screenshots (synthetic lab fixtures only).
- CI run / artifact identifiers are recorded in the final PR/issue archive.

## D-F8 — quality loop and independent review

<!-- REVIEW_EVIDENCE -->

### Automated quality loop (final head)

- `go test ./...`, `go build ./...`, `go vet ./...`: pass.
- `go mod verify`, `govulncheck`: see CI.
- Linux race/native, Windows native, install matrix, existing labs: CI.
- Frontend `typecheck`, `lint`, `npm test` (migration to 139+ unit tests),
  `npm audit --omit=dev --audit-level=high`, production build: pass.
- Full Playwright suite (auth + monitoring): 32/32 locally on the final working
  tree before CI.
- CI required checks: recorded in the final archive.
