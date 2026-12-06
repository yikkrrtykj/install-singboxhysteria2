#!/usr/bin/env python3
"""Near-capacity history database measurements for the Checkpoint D comparison.

The task requires the near-capacity test to use the REAL schema/store and a
database that is CLOSE TO the documented legitimate capacity bound -- not an
empty database and not a microbenchmark. This module does exactly that:

1. Build the v5 history database through the REAL monitor-v2 store
   (``monitor-v2/web/incident_history.py``: the store the Go runtime is a port
   of) and fill it with rows produced by that store's OWN projections
   (``project_sample`` / ``project_device_rows``) until its measured size is
   close to the frozen hard ceiling.

   Documented bound (both runtimes embed the same numbers):
     * ``RETENTION_TARGET_BYTES  = 48 MiB``  soft target
     * ``RETENTION_CEILING_BYTES = 64 MiB``  hard ceiling
       ``monitor-v2/web/incident_history.py:175-178``
       ``um/internal/monitorcore/history/testdata/schema.json:146,176``
       (the Go binary embeds that JSON -- ``history/schema.go:78-96``).
   The pre-fill target defaults to 87.5% of the ceiling (56 MiB): strictly above
   the soft target and strictly below the ceiling, so neither runtime's startup
   retention pass prunes it and the measurement is genuinely at capacity.

   Row counts are bounded by the retention contract itself: 7 days at the 5 s
   sample cadence is ``RETENTION_SECONDS / SAMPLE_INTERVAL_SECONDS`` rows
   (``incident_history.py:172,176``), which is the legitimate maximum, so the
   file is filled with a REAL timeline shape rather than synthetic blobs.

2. Verify the real store ADOPTS the near-capacity file (``open()`` -> health
   enabled, bounded reads return the rows), which is the same takeover direction
   the Go compatibility tests exercise.

3. Measure, at that size:
     * query latency through the real HTTP surface of each runtime
       (``/api/v1/diagnostics/timeline?limit=2000``, incidents, markers,
       evidence, snapshot),
     * write latency through the real store write paths:
         - Python: ``IncidentHistory.record_marker`` and ``on_publish``
           in-process (the store's own write methods),
         - Go: the formal service's ``POST /api/v1/markers`` write, driven
           through the real session + CSRF + step-up chain
           (``monitorweb/dispatch.go:204-207`` and ``server.go:317-326``).

The near-capacity build is pure SQLite + the real Python store, so it is also
exercisable on the Windows dev host for logic validation (the HTTP/service legs
remain Linux-only).
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
import urllib.parse
from pathlib import PurePosixPath

from . import evidence

try:  # the shared lab library is on sys.path because the driver puts it there
    import um_lt_lab_lib as lab_httplib
except ImportError:  # pragma: no cover - only for standalone imports
    lab_httplib = None

# The repository root, derived from this file: um/deploy/lab/g2b_soak/capacity.py
REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", ".."))
MONITOR_V2 = os.path.join(REPO_ROOT, "monitor-v2")
CAPACITY_RUN_ID = "c" * 32

# Read paths exercised at near capacity. Each entry is (path, route label,
# expected status). The limits are the wire maximum the stores clamp to:
# ``history.QueryLimitMax = 2000`` / ``QUERY_LIMIT_MAX = 2000``.
QUERY_ROUTES = (
    ("/api/v1/diagnostics/timeline?limit=2000", "timeline_limit_2000", 200),
    ("/api/v1/incidents?limit=500", "incidents_limit_500", 200),
    ("/api/v1/markers?limit=500", "markers_limit_500", 200),
    ("/api/v1/snapshot", "snapshot", 200),
)

MARKER_WRITE_KIND = "operator_event"
INCIDENT_CATEGORY = "vps_outbound"


class CapacityError(RuntimeError):
    """The capacity fixture could not be built or measured."""


# ---------------------------------------------------------------------------
# Real monitor-v2 store import
# ---------------------------------------------------------------------------


def import_history_module():
    """Import the REAL Python history store the Go package ports.

    Running the oracle's own module is the point: re-typing 400 lines of DDL in
    the lab would be a second schema that could agree with itself.
    """
    if MONITOR_V2 not in sys.path:
        sys.path.insert(0, MONITOR_V2)
    from web import incident_history as ih  # noqa: E402 - path set above
    return ih


# ---------------------------------------------------------------------------
# Reusable row builders (real projections)
# ---------------------------------------------------------------------------


def _snapshot_document(epoch, device_count=2, device_prefix="soak-device"):
    """A minimal snapshot in the shape ``project_sample`` reads.

    Only the aggregate/device fields are populated: the store's projections read
    exactly these, and they are the fields the broker publishes in production.
    """
    import datetime
    iso = datetime.datetime.fromtimestamp(
        float(epoch), datetime.timezone.utc).isoformat()
    devices = {}
    for index in range(device_count):
        name = "%s-%02d" % (device_prefix, index)
        devices[name] = {
            "name": name,
            "status": "active",
            "uplink_rate": 1024.0 + index,
            "downlink_rate": 4096.0 + index,
            "protocols": {
                "vless-in": {
                    "inbound_type": "reality",
                    "active_connections": 2 + index,
                    "uplink_rate": 512.0,
                    "downlink_rate": 2048.0,
                    "uplink_total": 1 << 20,
                    "downlink_total": 4 << 20,
                },
                "hy2-in": {
                    "inbound_type": "hysteria2",
                    "active_connections": 1,
                    "uplink_rate": 256.0,
                    "downlink_rate": 1024.0,
                    "uplink_total": 1 << 19,
                    "downlink_total": 1 << 21,
                },
            },
        }
    return {
        "devices": devices,
        "active_connections": sum(
            proto["active_connections"]
            for device in devices.values()
            for proto in device["protocols"].values()),
        "stale": False,
        "api_status": "ok",
        "collector_uptime_seconds": 1234.5,
        "snapshot_generated_at": iso,
        "last_success_at": iso,
    }


def _sample_rows(ih, first_epoch, count, interval):
    rows = []
    for index in range(count):
        epoch = first_epoch + index * interval
        rows.append(ih.project_sample(_snapshot_document(epoch), CAPACITY_RUN_ID,
                                      1, epoch))
    return rows


def _device_rows(ih, first_epoch, count, interval, device_count=2,
                 device_prefix="soak-device"):
    rows = []
    for index in range(count):
        epoch = first_epoch + index * interval
        for row in ih.project_device_rows(
                _snapshot_document(epoch, device_count, device_prefix),
                CAPACITY_RUN_ID, epoch):
            row["reason"] = "heartbeat"
            rows.append(row)
    return rows


def _insert(conn, table, columns, rows):
    placeholders = ", ".join("?" for _ in columns)
    sql = "INSERT INTO %s (%s) VALUES (%s)" % (
        table, ", ".join(columns), placeholders)
    conn.executemany(sql, [[row[column] for column in columns] for row in rows])


def _page_bytes(conn):
    pages = conn.execute("PRAGMA page_count").fetchone()[0]
    size = conn.execute("PRAGMA page_size").fetchone()[0]
    return int(pages) * int(size)


def _table_counts(conn):
    counts = {}
    for table in ("timeline_samples", "device_protocol_states",
                  "network_probe_samples", "operator_markers",
                  "incident_windows", "journal_runs", "journal_events",
                  "journal_ingest_audit"):
        try:
            counts[table] = conn.execute(
                "SELECT COUNT(*) FROM %s" % table).fetchone()[0]
        except sqlite3.Error:
            counts[table] = None
    return counts


# ---------------------------------------------------------------------------
# Near-capacity database build
# ---------------------------------------------------------------------------


def build_near_capacity_db(dest_dir, fraction=0.875, time_budget_seconds=240.0):
    """Create and fill a v5 history DB close to the documented ceiling.

    Returns a metadata document with the size, the bound it targets, the row
    counts and the real-store adoption results. Raises CapacityError when the
    file cannot be brought inside the legitimate budget.
    """
    ih = import_history_module()
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    started = time.time()
    # Create the schema through the REAL store, then close it and fill with the
    # store's own projections using bulk inserts (the store itself throttles
    # samples to one per 5 s, which would take 7 real days; the ROWS and the
    # SCHEMA are identical to what it writes).
    creator = ih.IncidentHistory(dest_dir, run_id=CAPACITY_RUN_ID,
                                 monitor_version="g2b-soak-capacity",
                                 journal_exchange_dir=None)
    creator.open()
    created_health = creator.health()
    creator.close()
    db_path = os.path.join(dest_dir, ih.DB_NAME)
    if not created_health.get("enabled"):
        raise CapacityError(
            "the real monitor-v2 store refused to create the history schema: %r"
            % (created_health,))

    ceiling = int(ih.RETENTION_CEILING_BYTES)
    soft_target = int(ih.RETENTION_TARGET_BYTES)
    retention = float(ih.RETENTION_SECONDS)
    sample_interval = float(ih.SAMPLE_INTERVAL_SECONDS)
    heartbeat_interval = float(ih.DEVICE_HEARTBEAT_SECONDS)
    target_bytes = int(min(ceiling * 0.99,
                           max(soft_target + 1, int(ceiling * fraction))))
    now = time.time()
    # Stay inside the retention window: the store's startup pass deletes rows
    # older than now - RETENTION_SECONDS, so start a margin inside it wide enough
    # for the fixture build, the copy and the runtime start (10 minutes). The
    # last row stays a minute in the past so no row carries a future timestamp.
    first_epoch = now - retention + 600.0
    last_epoch = now - 60.0

    # Retention-contract maxima for the row counts. At the 5 s sample cadence the
    # 7-day window allows at most this many samples; that is the legitimate
    # maximum timeline shape and the reason the file is filled by count AND size
    # rather than by a fabricated blob.
    max_samples = int((last_epoch - first_epoch) / sample_interval) + 1
    max_state_epochs = int((last_epoch - first_epoch) / heartbeat_interval) + 1
    # Timeline samples are the dominant, real history table; budget roughly 60%
    # of the file for them, then fill the remaining headroom with real
    # device-protocol-state rows (the same projection the store writes on a
    # heartbeat) so the file reaches the target without inventing a new row type.
    sample_budget = int(target_bytes * 0.60)

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA synchronous=OFF")  # fixture build; not a durability claim
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        # -- 1. real timeline samples, up to the budget or the contract maximum
        inserted_samples = 0
        while inserted_samples < max_samples:
            if time.time() - started > time_budget_seconds:
                break
            batch = min(2000, max_samples - inserted_samples)
            rows = _sample_rows(
                ih, first_epoch + inserted_samples * sample_interval,
                batch, sample_interval)
            conn.execute("BEGIN")
            _insert(conn, "timeline_samples", list(ih.SAMPLE_COLUMNS), rows)
            conn.commit()
            inserted_samples += batch
            size = _page_bytes(conn)
            if size >= sample_budget:
                break

        # -- 2. real device-state rows until the file is close to the ceiling.
        # Each round adds whole (device, inbound) rows for heartbeats inside the
        # same retention window; a new device generation keeps (epoch, device)
        # combinations unique when the epoch space of one generation is used up.
        state_bytes_per_row = 220.0
        epoch_offset = 0
        generation = 0
        extra_rows_written = 0
        state_base_size = size
        guard = 0
        while size < int(target_bytes * 0.985) and guard < 80:
            guard += 1
            if time.time() - started > time_budget_seconds:
                break
            remaining = target_bytes - size
            if extra_rows_written:
                state_bytes_per_row = max(
                    32.0,
                    float(size - state_base_size) / extra_rows_written)
            budget_rows = int(remaining / state_bytes_per_row) + 512
            budget_rows = max(512, min(30000, budget_rows))
            device_count = 2 + generation * 2
            pairs = max(1, budget_rows // (2 * device_count))
            if epoch_offset + pairs > max_state_epochs:
                generation += 1
                epoch_offset = 0
                device_count = 2 + generation * 2
                pairs = max(1, min(budget_rows // (2 * device_count),
                                   max_state_epochs))
            prefix = "soak-device-g%02d" % generation
            rows = _device_rows(
                ih, first_epoch + epoch_offset * heartbeat_interval,
                pairs, heartbeat_interval, device_count, prefix)
            conn.execute("BEGIN")
            _insert(conn, "device_protocol_states",
                    list(ih.DEVICE_STATE_COLUMNS), rows)
            conn.commit()
            epoch_offset += pairs
            extra_rows_written += len(rows)
            size = _page_bytes(conn)

        # The fixture rows the read routes need: one CLOSED incident window and
        # two operator markers (same row shape the accepted takeover fixture
        # uses, um/internal/monitorcore/history/testdata/seed_takeover.py:87-104).
        conn.execute("BEGIN")
        incident_start = now - 3600.0
        conn.execute(
            "INSERT INTO incident_windows (classifier_version, state, category,"
            " analysis_start_epoch, first_signal_epoch, last_signal_epoch,"
            " last_classified_end_epoch, closed_epoch, closure_reason, buckets,"
            " evidence_bits, unknown_bits, created_epoch, updated_epoch)"
            " VALUES (1, 'closed', ?, ?, ?, ?, ?, ?, 'clean_buckets', 2, 0, 0, ?, ?)",
            (INCIDENT_CATEGORY, incident_start, incident_start + 30,
             incident_start + 60, incident_start + 90, incident_start + 120,
             incident_start, incident_start + 120))
        incident_id = conn.execute(
            "SELECT incident_id FROM incident_windows ORDER BY incident_id DESC"
            " LIMIT 1").fetchone()[0]
        for index in range(2):
            epoch = now - 600.0 - index * 60.0
            conn.execute(
                "INSERT INTO operator_markers (epoch, kind, created_epoch)"
                " VALUES (?, ?, ?)", (epoch, MARKER_WRITE_KIND, epoch))
        conn.commit()
        size = _page_bytes(conn)
        counts = _table_counts(conn)
    finally:
        conn.close()

    if size > ceiling:
        raise CapacityError(
            "pre-filled history database is %d bytes, over the documented hard "
            "ceiling %d: refusing to measure a database the product itself "
            "would prune" % (size, ceiling))

    # Real-store adoption check: the near-capacity file must be readable by the
    # same store that will be exercised, exactly like the rollback direction of
    # the Go compatibility tests.
    adoption = {"enabled": False, "reason": None}
    store = ih.IncidentHistory(dest_dir, run_id=CAPACITY_RUN_ID,
                               monitor_version="g2b-soak-capacity",
                               journal_exchange_dir=None)
    store.open()
    try:
        health = store.health()
        adoption["enabled"] = bool(health.get("enabled"))
        adoption["degraded"] = bool(health.get("degraded"))
        adoption["last_error_code"] = health.get("last_error_code")
        timeline = store.query_timeline(limit=2000)
        adoption["timeline_sample_rows"] = len(timeline.get("samples") or [])
        adoption["timeline_device_rows"] = len(
            timeline.get("device_states") or [])
        outcome, incidents = store.query_incidents(state=None, limit=10)
        adoption["incidents_outcome"] = str(outcome)
        adoption["incidents_rows"] = len((incidents or {}).get("incidents") or [])
        outcome, markers = store.query_markers(limit=10)
        adoption["markers_outcome"] = str(outcome)
        adoption["markers_rows"] = len((markers or {}).get("markers") or [])
        outcome, detail = store.incident_detail(int(incident_id))
        adoption["incident_detail_outcome"] = str(outcome)
        adoption["incident_detail_present"] = bool(detail)
        outcome, section = store.evidence_section(
            "samples", incident_start, incident_start + 180)
        adoption["evidence_outcome"] = str(outcome)
        adoption["evidence_rows"] = len((section or {}).get("rows") or [])
    finally:
        store.close()

    return {
        "dir": dest_dir,
        "db_path": db_path,
        "bytes": size,
        "target_bytes": target_bytes,
        "soft_target_bytes": soft_target,
        "ceiling_bytes": ceiling,
        "pct_of_ceiling": round(100.0 * size / float(ceiling), 3),
        "fraction_requested": fraction,
        "rows": counts,
        "incident_id": int(incident_id),
        "adoption": adoption,
        "build_seconds": round(time.time() - started, 3),
        "shape": "schema_version 5, created by the real monitor-v2 store; rows "
                 "produced by its own project_sample/project_device_rows",
    }


# ---------------------------------------------------------------------------
# Live SQLite metrics (used by the driver every minute and by the capacity run)
# ---------------------------------------------------------------------------


def sqlite_metrics(db_path, row_tables=None):
    """File sizes + bounded row counts of a live history database.

    Reads are read-only with a short busy timeout: the writer holds the single
    connection, and a momentary lock contention must not perturb the soak. A
    failed read is reported (the caller counts it) rather than raised.
    """
    result = {"path_present": os.path.isfile(db_path), "bytes": None,
              "journal_bytes": 0, "wal_bytes": 0, "rows": {},
              "read_error": None}
    if not db_path or not os.path.isfile(db_path):
        return result
    try:
        result["bytes"] = os.path.getsize(db_path)
    except OSError as exc:
        result["read_error"] = "stat: %s" % exc
    for suffix, key in (("-journal", "journal_bytes"), ("-wal", "wal_bytes")):
        try:
            result[key] = os.path.getsize(db_path + suffix)
        except OSError:
            result[key] = 0
    tables = row_tables or (
        "timeline_samples", "device_protocol_states", "network_probe_samples",
        "operator_markers", "incident_windows", "journal_runs", "journal_events")
    try:
        conn = sqlite3.connect(_sqlite_uri(db_path), uri=True, timeout=1.0)
        try:
            conn.execute("PRAGMA busy_timeout=1000")
            for table in tables:
                try:
                    result["rows"][table] = conn.execute(
                        "SELECT COUNT(*) FROM %s" % table).fetchone()[0]
                except sqlite3.Error:
                    result["rows"][table] = None
        finally:
            conn.close()
    except sqlite3.Error as exc:
        result["read_error"] = str(exc)
    return result


def _sqlite_uri(path, mode="ro"):
    """Build a read-only sqlite URI that works for POSIX and Windows paths."""
    as_posix = PurePosixPath(str(path).replace("\\", "/")).as_posix()
    return "file:%s?mode=%s" % (
        urllib.parse.quote(as_posix, safe="/:"), mode)


# ---------------------------------------------------------------------------
# Write latency through the real store (Python runtime)
# ---------------------------------------------------------------------------


def _stats(values):
    return evidence.latency_stats(values)


def python_store_write_latency(db_dir, iterations=20):
    """Measure the REAL Python store's write paths at near capacity.

    Two write paths are timed separately:
      * ``record_marker`` -- one bounded insert + commit (the operator evidence
        write the marker route uses);
      * ``on_publish`` -- the publication write (one sample every 5 s of the
        store's own clock; the injected clock advances 5 s per call so each call
        is a REAL sample write rather than a no-op).
    """
    ih = import_history_module()
    clock = [time.time() - 60.0]
    store = ih.IncidentHistory(db_dir, run_id=CAPACITY_RUN_ID,
                               clock=lambda: clock[0],
                               monitor_version="g2b-soak-capacity",
                               journal_exchange_dir=None)
    store.open()
    health = store.health()
    if not health.get("enabled"):
        store.close()
        raise CapacityError("the real store refused the near-capacity database "
                            "for the write probe: %r" % (health,))
    marker_ms = []
    publish_ms = []
    marker_outcomes = {}
    errors = []
    after_health = health
    try:
        for _index in range(int(iterations)):
            started = time.perf_counter()
            outcome, _row = store.record_marker(MARKER_WRITE_KIND)
            elapsed = (time.perf_counter() - started) * 1000.0
            marker_ms.append(elapsed)
            marker_outcomes[str(outcome)] = marker_outcomes.get(str(outcome), 0) + 1
            if str(outcome) != str(ih.OUTCOME_RECORDED):
                errors.append("record_marker outcome %r" % (outcome,))
        for index in range(int(iterations)):
            clock[0] += float(ih.SAMPLE_INTERVAL_SECONDS)
            started = time.perf_counter()
            store.on_publish(_snapshot_document(clock[0]), index + 1)
            elapsed = (time.perf_counter() - started) * 1000.0
            publish_ms.append(elapsed)
        after_health = store.health()
    finally:
        store.close()
    return {
        "marker_insert": _stats(marker_ms),
        "on_publish_sample_write": _stats(publish_ms),
        "marker_outcomes": marker_outcomes,
        "health_enabled": bool(health.get("enabled")),
        "health_after_enabled": bool(after_health.get("enabled")),
        "health_after_degraded": bool(after_health.get("degraded")),
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# HTTP latency probes (comparison: same client for both runtimes)
# ---------------------------------------------------------------------------


def _require_http():
    if lab_httplib is None:
        raise CapacityError(
            "capacity HTTP probes require um/deploy/lab on sys.path")
    return lab_httplib


def _json_request(client, method, url, body=None, headers=None, timeout=30.0):
    """One JSON round trip returning ``(status, document, elapsed_ms)``."""
    started = time.perf_counter()
    status, _response_headers, raw = client.request(
        method, url, body=body, headers=headers, timeout=timeout)
    elapsed = (time.perf_counter() - started) * 1000.0
    document = None
    try:
        document = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        document = None
    return status, document, elapsed


def query_latency_suite(base_url, password, iterations=15, incident_id=None):
    """Measure the bounded read routes through one runtime's real HTTP surface.

    The SAME client code runs against Python and Go (their wire contracts are the
    same), so the comparison is a runtime comparison, not a client comparison.
    """
    _require_http()
    base_url = base_url.rstrip("/")
    client = lab_httplib.HttpClient()
    login_status, login_document, _elapsed = _json_request(
        client, "POST", base_url + "/api/v1/login",
        body={"password": password})
    if login_status != 200:
        raise CapacityError("capacity query probe could not log in: status=%s "
                            "body=%r" % (login_status, login_document))
    routes = list(QUERY_ROUTES)
    if incident_id:
        routes.append((
            "/api/v1/evidence?section=samples&incident_id=%d" % int(incident_id),
            "evidence_samples", 200))
    results = {}
    for path, label, expected in routes:
        values = []
        statuses = {}
        for _index in range(int(iterations)):
            status, document, elapsed = _json_request(
                client, "GET", base_url + path)
            statuses[str(status)] = statuses.get(str(status), 0) + 1
            if status == expected and document is not None:
                values.append(elapsed)
        results[label] = {
            "latency": _stats(values),
            "statuses": statuses,
            "expected_status": expected,
        }
    return {"base_url": base_url, "routes": results,
            "iterations": int(iterations)}


def go_marker_write_latency(base_url, password, iterations=20):
    """Measure the FORMAL Go service's marker write at near capacity.

    The full real chain is exercised: login -> session probe (CSRF token) ->
    step-up -> ``POST /api/v1/markers`` with the documented ``X-CSRF-Token``
    header. The timed span is the HTTP round trip of the write itself, which
    includes the service handler, the history store insert and the commit.
    """
    _require_http()
    base_url = base_url.rstrip("/")
    client = lab_httplib.HttpClient()
    login_status, login_document, _elapsed = _json_request(
        client, "POST", base_url + "/api/v1/login",
        body={"password": password})
    if login_status != 200:
        raise CapacityError("go capacity write probe could not log in: status=%s"
                            " body=%r" % (login_status, login_document))
    status, session, _elapsed = _json_request(
        client, "GET", base_url + "/api/v1/session")
    csrf = (session or {}).get("csrf_token") if isinstance(session, dict) else None
    if status != 200 or not csrf:
        raise CapacityError("go capacity write probe could not read a CSRF "
                            "token: status=%s body=%r" % (status, session))
    step_status, step_document, _elapsed = _json_request(
        client, "POST", base_url + "/api/v1/step-up",
        body={"password": password}, headers={"X-CSRF-Token": csrf})
    if step_status != 200:
        raise CapacityError("go capacity write probe could not step up: status=%s"
                            " body=%r" % (step_status, step_document))
    values = []
    statuses = {}
    errors = []
    for _index in range(int(iterations)):
        started = time.perf_counter()
        status, _response_headers, raw = client.request(
            "POST", base_url + "/api/v1/markers",
            body={"kind": MARKER_WRITE_KIND},
            headers={"X-CSRF-Token": csrf}, timeout=30.0)
        elapsed = (time.perf_counter() - started) * 1000.0
        statuses[str(status)] = statuses.get(str(status), 0) + 1
        if status == 200:
            values.append(elapsed)
            try:
                document = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                document = None
            if not isinstance(document, dict) or "marker_id" not in document:
                errors.append("200 response without marker_id")
        else:
            errors.append("status %s: %r" % (status, raw[:200]))
    return {"marker_write": _stats(values), "statuses": statuses,
            "errors": errors, "iterations": int(iterations),
            "route": "POST /api/v1/markers (session+CSRF+step-up)"}


def live_write_rate(db_path, window_seconds=30.0, row_table="timeline_samples"):
    """Rows/second the live runtime wrote into the history DB over a window.

    This is an externally visible counter (the file and its row counts), not an
    internal instrumentation number: it is measured before/after from SQLite.
    """
    before = sqlite_metrics(db_path)
    started = time.time()
    time.sleep(float(window_seconds))
    after = sqlite_metrics(db_path)
    elapsed = time.time() - started
    rows_before = (before.get("rows") or {}).get(row_table)
    rows_after = (after.get("rows") or {}).get(row_table)
    bytes_before = before.get("bytes")
    bytes_after = after.get("bytes")
    return {
        "window_seconds": round(elapsed, 3),
        "row_table": row_table,
        "rows_before": rows_before,
        "rows_after": rows_after,
        "rows_written": (rows_after - rows_before)
        if (rows_after is not None and rows_before is not None) else None,
        "db_bytes_before": bytes_before,
        "db_bytes_after": bytes_after,
        "db_bytes_growth": (bytes_after - bytes_before)
        if (bytes_before is not None and bytes_after is not None) else None,
    }
