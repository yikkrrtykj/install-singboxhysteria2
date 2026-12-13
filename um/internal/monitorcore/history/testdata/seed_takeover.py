#!/usr/bin/env python3
"""Seed and verify a Monitor history database for the Go takeover experiment.

Two modes:

  seed <dir>     build the EXACT v5 schema with the oracle's own builders, then insert
                 real business rows: three timeline samples, one network-probe row,
                 two operator markers, one CLOSED incident window and a three-run
                 journal tail. The journal continuity row is advanced to the last run,
                 which is the state a production monitor would leave behind.

  verify <dir>   open the database with the REAL IncidentHistory and report what the
                 Python runtime thinks of it, plus raw table counts. A database written
                 by Go must remain readable here -- this is the rollback direction.

Nothing here is imported by the product; this is an acceptance fixture.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
MONITOR = os.path.join(REPO, "monitor-v2")
for path in (HERE, MONITOR):
    if path not in sys.path:
        sys.path.insert(0, path)

import make_db  # noqa: E402
from web import incident_history as ih  # noqa: E402

NOW = 1757000000.0
RUN_ID = "f" * 32
SAMPLE_EPOCHS = [NOW - 120, NOW - 60, NOW]
MARKER_EPOCHS = [NOW - 300, NOW - 240]
INCIDENT_START = NOW - 3600
INCIDENT_SIGNAL = NOW - 3500
INCIDENT_CLASSIFIED = NOW - 3400
INCIDENT_CLOSED = NOW - 3300


def _iso(epoch):
    return ih._iso(epoch)


def _digest(path):
    handle = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            handle.update(chunk)
    return handle.hexdigest()


def seed(directory, version=5):
    make_db.make(directory, version, NOW)
    conn = sqlite3.connect(os.path.join(directory, ih.DB_NAME))
    try:
        for epoch in SAMPLE_EPOCHS:
            conn.execute(
                "INSERT INTO timeline_samples (epoch, iso_utc, run_id,"
                " monitor_uptime_seconds, snapshot_version, snapshot_generated_at,"
                " last_success_at, collector_stale, api_status,"
                " total_active_connections, reality_active_connections,"
                " hysteria2_active_connections, other_active_connections,"
                " uplink_rate, downlink_rate, skipped_events, duplicate_events,"
                " identity_conflicts, abandoned_on_reset)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (epoch, _iso(epoch), RUN_ID, epoch - NOW + 900, 1, _iso(epoch),
                 _iso(epoch), 0, "ok", 3, 1, 1, 1, 12.5, 34.5, 0, 0, 0, 0))
        if version < 5:
            for index, epoch in enumerate(SAMPLE_EPOCHS):
                conn.execute(
                    "INSERT INTO device_protocol_states (epoch, iso_utc, run_id,"
                    " device, inbound, active_connections, device_status, uplink_rate,"
                    " downlink_rate, uplink_total, downlink_total, reason)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (epoch, _iso(epoch), RUN_ID, "device-%d" % index, "vless-in",
                     index + 1, "online", 1.5 + index, 2.5 + index, 100 + index,
                     200 + index, "heartbeat" if index == 1 else "change"))
        if version >= 2:
            for seq in (1, 2, 3):
                conn.execute(
                    "INSERT INTO journal_runs (seq, run, source_epoch, boundary, lines,"
                    " eligible, info_dropped, nomatch_dropped, priority_unusable, pfail,"
                    " limited, first_ts, last_ts, record_count, event_count,"
                    " ingested_epoch, ingested_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (seq, RUN_ID, seq, "NONE", 1, 1, 0, 0, 0, 0, 0,
                     NOW - 200 + seq, NOW - 200 + seq, 1, 1, NOW, _iso(NOW)))
                conn.execute(
                    "INSERT INTO journal_events (seq, ts, cls, proto, port, dcls, fp, n)"
                    " VALUES (?,?,?,?,?,?,?,?)",
                    (seq, NOW - 200 + seq, "dns", "Reality", 443, "https443", None, 1))
            conn.execute(
                "UPDATE journal_ingest_state SET terminal_seq = 3,"
                " last_consumed_seq = 3, updated_epoch = ? WHERE id = 1", (NOW,))
        if version >= 3:
            # One network-probe row inside the closed CHECK vocabulary.
            conn.execute(
                "INSERT INTO network_probe_samples (epoch, iso_utc, run_id, cycle_id,"
                " result_version, dns_status, dns_latency_ms, dns_error_code,"
                " https_status, https_latency_ms, https_error_code,"
                " udp_status, udp_latency_ms, udp_error_code,"
                " egress_status, egress_latency_ms, egress_error_code,"
                " egress_ip, egress_change)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (NOW - 90, _iso(NOW - 90), RUN_ID, "a" * 32, 1, "ok", 12, "NONE",
                 "ok", 10, "NONE", "ok", 8, "NONE", "ok", 9, "NONE",
                 "1.1.1.1", "unchanged"))
        if version >= 4:
            conn.execute(
                "INSERT INTO incident_windows (classifier_version, state, category,"
                " analysis_start_epoch, first_signal_epoch, last_signal_epoch,"
                " last_classified_end_epoch, closed_epoch, closure_reason, buckets,"
                " evidence_bits, unknown_bits, created_epoch, updated_epoch)"
                " VALUES (1, 'closed', 'vps_outbound', ?, ?, ?, ?, ?, 'clean_buckets',"
                " 2, 0, 0, ?, ?)",
                (INCIDENT_START, INCIDENT_SIGNAL, INCIDENT_SIGNAL + 30,
                 INCIDENT_CLASSIFIED, INCIDENT_CLOSED, INCIDENT_START,
                 INCIDENT_CLOSED))
            conn.execute(
                "UPDATE incident_runtime_state SET last_evaluated_end_epoch = ?,"
                " rearm_required = 0 WHERE id = 1", (INCIDENT_CLOSED,))
        if version >= 5:
            for epoch in MARKER_EPOCHS:
                conn.execute(
                    "INSERT INTO operator_markers (epoch, kind, created_epoch)"
                    " VALUES (?,?,?)",
                    (epoch, "operator_event", epoch))
        conn.commit()
    finally:
        conn.close()
    return {"digest": _digest(os.path.join(directory, ih.DB_NAME))}


def verify(directory):
    result = {"raw": {}, "runtime": {}}
    conn = sqlite3.connect(os.path.join(directory, ih.DB_NAME))
    try:
        result["schema_version"] = conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
        objects = conn.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master"
            " ORDER BY type, name").fetchall()
        result["objects_digest"] = hashlib.sha256(
            repr(objects).encode("utf-8")).hexdigest()
        result["object_count"] = len(objects)
        for table in ("timeline_samples", "network_probe_samples",
                      "operator_markers", "incident_windows", "journal_runs",
                      "journal_events"):
            result["raw"][table] = conn.execute(
                "SELECT COUNT(*) FROM " + table).fetchone()[0]
        result["runtime"]["journal_terminal_seq"] = conn.execute(
            "SELECT terminal_seq FROM journal_ingest_state WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()

    history = ih.IncidentHistory(directory, RUN_ID, clock=lambda: NOW)
    history.open()
    health = history.health()
    result["runtime"]["enabled"] = health["enabled"]
    result["runtime"]["last_error_code"] = health["last_error_code"]
    outcome, incidents = history.query_incidents(state="closed", limit=10)
    result["runtime"]["incidents_outcome"] = str(outcome)
    result["runtime"]["incidents"] = [row["incident_id"]
                                      for row in incidents["incidents"]]
    outcome, markers = history.query_markers(limit=10)
    result["runtime"]["markers_outcome"] = str(outcome)
    result["runtime"]["markers"] = [row["marker_id"] for row in markers["markers"]]
    timeline = history.query_timeline(since=None, limit=10)
    result["runtime"]["samples"] = [row["epoch"] for row in timeline["samples"]]
    result["runtime"]["probe_rows"] = len(timeline["probe_rows"])
    outcome, section = history.evidence_section(
        "samples", NOW - 3600, NOW + 1)
    result["runtime"]["evidence_outcome"] = str(outcome)
    result["runtime"]["evidence_rows"] = len(section["rows"]) if section else 0
    history.close()

    result["digest"] = _digest(os.path.join(directory, ih.DB_NAME))
    return result


def bump(directory, value):
    conn = sqlite3.connect(os.path.join(directory, ih.DB_NAME))
    try:
        conn.execute("UPDATE meta SET value = ? WHERE key = 'schema_version'",
                     (value,))
        conn.commit()
    finally:
        conn.close()


def main():
    mode, directory = sys.argv[1], sys.argv[2]
    if mode == "seed":
        print(json.dumps(seed(directory)))
    elif mode == "verify":
        print(json.dumps(verify(directory)))
    elif mode == "bump":
        bump(directory, sys.argv[3])
        print(json.dumps({"bumped": sys.argv[3]}))
    else:
        raise SystemExit("unknown mode %r" % mode)


if __name__ == "__main__":
    main()