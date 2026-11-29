# UM-D Design System

Single design-system reference for the unified monitoring console
(`um/web`). It is intentionally small and closed: dense operations UI, one
chart library, one token source, no component framework.

## 1. Product information architecture

```
/                     事件总览 (event overview)
/vps                  VPS 节点 (Linux node inventory)
/vps/:nodeId          节点详情 (snapshot, metrics charts, config history)
/windows              Windows 终端 (wall/table, selection vs active)
/topology             A/B 关联 (logical Windows→Linux association)
/timeline             事件时间线 (recorded events + derived gaps)
/manage/events        事件管理 (catalog, create/rename/archive, purge flow)
/manage/events/:id    节点与映射 (nodes, tokens, config, mapping, aliases)
/manage/system        系统状态 (health, retention, capacity, audit, ledger)
/admin/users          用户与角色 (platform_admin only)
/account/*            登录会话 / 账户安全 / 修改密码
```

Global scope lives in the URL on monitoring routes only:
`?event=<uuid>&preset=6h|15m|1h|24h|7d|30d` or `&from=&to=&mode=historical`.
`preset=6h` (default) is omitted so `/` stays canonical. Management and account
pages never carry monitoring scope, so logout redirects and bookmarks are stable.

## 2. Tokens (`src/styles/tokens.css`)

- **Theme**: dark default + `[data-theme='light']` + OS preference fallback.
  Theme preference is the only localStorage value (no credential is stored).
- **Color**: canvas/panel/inset neutrals, one accent, and five semantic tones
  (`ok`, `warn`, `critical`, `info`, `neutral`) each with a subtle background and
  a matching chart color (`--chart-1..6`). Charts are restricted to those tokens.
- **Spacing**: 4 px base (`--space-1..10`), no arbitrary values in components.
- **Typography**: system UI stack 13.5 px base; monospace for identifiers,
  epochs and rates. `font-variant-numeric: tabular-nums` is global so columns and
  live numbers do not jitter.
- **Density**: 24/30 px control heights, 28 px table rows, 216 px sidebar
  (52 px collapsed), 48 px topbar (auto-height when the time picker expands to a
  second row). No 12-column grid: operational tables are full width.

## 3. Status semantics (non-color carriers)

`StatusPill.vue` always renders **glyph + text label + tone color**; color alone
is never the signal. The closed vocabularies live in `src/utils/format.ts`:

| Domain | Values | Notes |
| --- | --- | --- |
| derived node status | online, stale, offline, never_reported, unavailable, revoked | derived by the backend from last-seen + snapshot availability; the UI never derives its own status |
| availability | ok, partial, unavailable, unknown | `partial ≠ failure` |
| freshness | fresh, stale, unavailable | rev-7 traffic observation freshness |
| severity | info, warning, critical | agent event severity |
| service state | active, inactive, failed, unknown | frozen rev-5 service enum |
| protocol state | up, down, unknown | frozen rev-5 protocol enum |

Missing data renders `—`/“不可用”, never `0`.

## 4. Components (`src/components`)

| Component | Purpose |
| --- | --- |
| `ds/StatusPill` | closed status vocabulary with glyph + label |
| `ds/PageHeader` | title, subtitle, meta chips, actions |
| `ds/DataTable` | sticky header, client sort, empty slot, windowed rendering above 200 rows |
| `ds/PaginationBar` | server-paged lists |
| `ds/KpiTile` / `ds/MeterBar` | headline numbers and ratio meters |
| `ds/RouteDistribution` | six-token Windows route distribution (selected and active remain separate instances) |
| `ds/TimeRangePicker` | presets + custom range + UTC/local + live/historical |
| `ds/EventSwitcher` | server-scoped event catalog selector |
| `ds/RefreshControl` | manual refresh (cache-bypassing), cadence, last-updated age |
| `ds/DsDialog` / `ds/DrawerPanel` / `ds/ToastStack` | modal, side detail, notifications |
| `ds/EmptyState` / `ds/ErrorState` | explicit empty/error instead of fake data |
| `charts/TimeSeriesChart` | uPlot wrapper: line breaks on `null`, linked crosshair + drag-zoom, event markers, reset zoom |
| `AppShell` | sidebar/topbar, global scope, theme, role badge, sign-out, footer scope chips |

## 5. Interaction rules

- **Linked time axes**: every `TimeSeriesChart` on screen shares a uPlot sync key,
  so hovering or drag-selecting one chart moves the crosshair/zoom of all charts.
  `null` samples break lines; counters resets are marked `reset_before` and never
  interpolated.
- **URL state**: global event/time/mode is shareable and survives reload; a
  manual refresh bypasses the client cache (`queryClient.invalidate('mon:')`).
- **Scope reset**: switching event, logout or session expiry calls
  `queryClient.resetScope()` (abort in-flight, clear cache) so no prior-scope data
  can render afterwards.
- **Bounded concurrency**: at most 4 parallel monitoring reads; identical keys
  de-duplicate; cache TTL 10–15 s; maximum 200 cache entries.
- **Responsive**: sidebar becomes an overlay below 1024 px; tables scroll
  horizontally rather than dropping columns; the Windows wall can go fullscreen.

## 6. Accessibility

- Focus-visible outlines on all interactive elements.
- Status never communicated by color only (glyph + label), `aria-label` on icon
  buttons, `role="dialog"`/`aria-modal` for dialogs and drawers, `aria-live` for
  toasts, `aria-sort` on sortable table headers, `role="progressbar"` on meters.
- Keyboard: dialogs/drawers close via their visible close button; native
  selects/inputs are used for all filters (no custom listbox traps).

## 7. Performance budgets

- Initial authenticated bundle ≈ 155 kB (58 kB gzip); uPlot and the node-detail
  charts are code-split into the `/vps/:nodeId` chunk (≈ 72 kB) via lazy routes.
- Chart points are hard-capped at 600 per request; node pages at 500 rows;
  timeline at 500 items; table virtualization above 200 rows.
- Server query budgets and measured p50/p95 are recorded in
  `um/docs/um-d-acceptance-evidence.md`.

## 8. Boundaries

The console is a read-only projection of frozen contracts. It never fabricates
metrics for Windows v1, never sums rev-7 lower bounds into a “total traffic”,
never uses `received_at` for ordering, never claims 30-day raw 30 s history, and
never treats archived/purged events as live data. Management actions call the
existing B4 API only and remain server-authorized.


## 9. Final-closure additions (UM-D D-F1–D-F5)

- **Protocol traffic**: `components/traffic/NodeTrafficPanel.vue` (per-inbound
  Reality/Hysteria2 cards, inbound selector, linked rate + cumulative
  lower-bound charts) and `TrafficOverviewPanel.vue` (coverage, per-VPS values,
  compatibly-aggregated lower bounds with explicit blocking reasons). Rates are
  bytes/second; `≥` marks all cumulative lower bounds; stale is labelled stale;
  unavailable never renders as 0.
- **Historical vs current**: when `mode=historical` or a custom window is active,
  monitoring pages label the observation instant and use snapshot-as-of data;
  "当前状态" areas (derived node status, current latest snapshot) are explicitly
  labelled and never presented as the historical state.
- **Linked charts**: the traffic charts reuse the same linked uPlot wrapper
  (shared crosshair/zoom), with epoch-change and gap annotations. Host NIC
  counter epochs come from the snapshot stream; the rev-7 traffic source epoch is
  a separate concept and is never mixed with it.
- **Timeline**: node drilldown carries the relevant historical range; config
  history marks the version effective at the observed instant.
- **Token lifecycle UI**: enrollment token states are `unused/used/revoked/expired`
  (not `active`); revoke is available for `unused` tokens and the status pill
  maps the closed vocabulary correctly.
