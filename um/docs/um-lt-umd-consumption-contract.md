# UM-LT → UM-D Traffic Data Consumption Contract (Rev-7)

Status: **Normative handoff specification for UM-D (dashboard/UI) consuming the
rev-7 read-only Linux traffic observation endpoints.** Does NOT authorize
starting UM-D or production deployment.

Endpoints (authenticated browser plane: Cloudflare Access + active UM-C local
session + RBAC event scope, read-only `GET`):

- `GET /web/api/traffic/latest`
- `GET /web/api/traffic/history`

OpenAPI schema: [`um-c-auth-api.openapi.json`](um-c-auth-api.openapi.json).
Normative protocol: [`../../docs/um/um-a/04-node-protocol-v1.rev7.md`](../../docs/um/um-a/04-node-protocol-v1.rev7.md).
Data semantics: [`../../docs/um/um-lt-data-semantics.md`](../../docs/um/um-lt-data-semantics.md).

## 1. Storage & Resolution Contract (Read Before Building Charts)

| Surface | Backing Store | Resolution & Retention | What UM-D MUST NOT Claim |
| --- | --- | --- | --- |
| `/web/api/traffic/latest` (`points` + `observations`) | Bounded 64-report raw ring (`traffic_observation_reports` + `traffic_observations`) | Most recent observation per `(event_id, node_id, inbound_tag, kind)` ordered by `observed_at` (never `received_at`); superseded to `[]` when newest `observations[]` state is `unavailable` | Never render `0` when `points` is empty and `observations[].availability == "unavailable"` |
| `/web/api/traffic/history` (recent tail) | Bounded 64-report raw ring per node | Full agent cadence (30–300 s) for the most recent **64 reports** per node (~32 min at 30 s cadence, ~5.3 h at 300 s cadence) | **Does NOT provide 30 days of full 30-second raw traffic history** |
| `/web/api/traffic/history` (older history up to 30 d) | `traffic_observation_buckets` via `traffic_history_view` | **900-second (15-minute)** monotone lower-bound bucket samples per `(node_id, inbound_tag, source_epoch, bucket_start)` for 30 days active (+ 30 days Policy-B archive tail), deduplicated against measured raw-ring windows. At most **2** `source_epoch` samples are retained per `(node_id, inbound_tag, bucket_start)` window, so pathological monitor-restart churn cannot grow history without bound; older same-window epochs are superseded samples (never merged or differenced) | Never claim 30-second granularity across 30 days; never assume every restart epoch survives inside one 15-minute window; query range capped at 30 days and 2,000 rows (`truncated: true` when clipped) |

## 2. Field Semantics & Units

1. **Lower-bound byte counters (`uplink_observed_lower_bound_bytes`, `downlink_observed_lower_bound_bytes`)**:
   - Exact integers in `[0, 2^53 - 1]` (`9007199254740991`), or `null`.
   - `exactness` is always `"lower_bound"`; `counter_scope` is always `"observation_epoch"`.
   - **Display rule**: UM-D MUST label these values as **observed lower bounds** (e.g. "Observed ≥ X"), NEVER as "Total", "Exact", "Used", or billing/quota figures.
   - `uplink` = client → server (upload); `downlink` = server → client (download).
2. **Rate fields & units (`uplink_observed_rate_bps`, `downlink_observed_rate_bps`)**:
   - **Unit is BYTES per second (B/s)** — derived directly from `monitor-v2` (`uplink_delta_bytes / elapsed_seconds`), NOT bits per second!
   - If UM-D renders bits/s (bps / Mbps), UM-D MUST multiply by `8` explicitly and label the unit unambiguously; if rendering B/s (KB/s, MB/s), display directly without dividing/multiplying by 8.
   - Instantaneous/interval observation of active connections over `rate_window_seconds` (seconds); `null` when stale, unavailable, or no active update window. Never render `null` rate as `0`.
3. **Observation epoch (`source_epoch`)**:
   - 32-lowercase-hex monitor accumulator epoch, completely independent of host-boot `counter_epoch`.
   - A `source_epoch` change marks a monitor restart/accumulator reset.
   - **Hard rule**: UM-D MUST NEVER difference byte counters across different `source_epoch` values, MUST NOT draw a continuous delta line across an epoch change, and MUST render an explicit epoch-reset marker.
   - Pre-epoch lifecycle caveat: the first observation after a monitor restart may be non-zero because active/recently-closed connections carry their authoritative lifecycle totals. It is an observed lower bound on observed lifecycles, not a pure epoch delta and not a daemon-lifetime total.
4. **Freshness (`freshness`) & Age (`age_seconds` / `observed_at` vs `collected_at`)**:
   - `fresh`: `monitor_stale == false` and `age_seconds <= max(2 * effective_cadence_seconds, 120)` (120–600 s).
   - `stale`: usable older/monitor-stale observation (`age_seconds <= 86400`), `availability` capped at `"partial"`. UM-D MUST badge stale data visibly and never display it as current/ok.
   - `unavailable`: no usable observation; paired with `availability == "unavailable"`.
5. **Gaps (`gap_before_seconds`)**:
   - Present on `/web/api/traffic/history` rows only when the previous returned row belongs to the **same** `(event_id, node_id, inbound_tag, kind)` series AND the **same** `source_epoch`.
   - `null` means series start, epoch boundary, or unsampled boundary — UM-D MUST break the chart line (never interpolate or fill with zero).
6. **Unavailable states & `null` vs `0`**:
   - Zero-epoch sentinel (`source_epoch = "00000000000000000000000000000000"`, `observed_at = 0`) and status-only real-epoch unavailable reports (`availability = "unavailable"`, `points = []`) supersede any older latest value.
   - UM-D MUST inspect `observations[]` alongside `points[]` on `/web/api/traffic/latest`: when `observations[]` reports `availability == "unavailable"`, display `UNAVAILABLE / UNKNOWN` — never `0` and never stale cached numbers.
   - A numeric `0` is valid ONLY inside a coherent `ok`/`partial` observation (e.g. an idle observed inbound).
7. **Cross-node aggregation limits**:
   - Any cross-node or event-level sum MUST include only nodes with available observations (`ok`/`partial`), exclude rev-5 / Windows / `unavailable` nodes (never treating them as `0`), display the coverage ratio (e.g. `K / N nodes observed`), and explicitly label the sum as an **observed lower bound**.
   - Never sum or difference across mismatched `source_epoch` intervals to fabricate continuous fleet totals.
