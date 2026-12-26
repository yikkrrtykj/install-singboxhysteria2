#!/usr/bin/env python3
"""Read-only HTTP probes for the opt-in switch rehearsal of the installed unit.

The systemd lab runs a DARK baseline, then places the two reviewed opt-in files at
the packaged paths (`/etc/singbox-monitor/service-api.secret` and
`/etc/singbox-monitor/probe-targets.json`, one at a time), restarts the unit and
removes them again. These tiny read-only commands give the bash driver a stable
JSON view of the authenticated snapshot / timeline probe status; they never write
anything and never print credentials or tokens.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from monitor_systemd_checks import json_of, request  # noqa: E402


def login(port: int, password: str) -> str:
    status, headers, raw = request(port, "POST", "/api/v1/login",
                                   {"password": password})
    if status != 200:
        raise SystemExit("login failed: status=%s body=%r" % (status, raw[:160]))
    cookie = ""
    for part in headers.get("set-cookie", "").split(";"):
        part = part.strip()
        if part.startswith("monitor_session="):
            cookie = part.split("=", 1)[1]
    if not cookie:
        raise SystemExit("login set no monitor_session cookie")
    return cookie


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("snapshot", "timeline-probes"))
    parser.add_argument("--port", type=int, default=9191)
    parser.add_argument("--password", required=True)
    args = parser.parse_args()
    cookie = login(args.port, args.password)
    if args.command == "snapshot":
        status, _headers, raw = request(args.port, "GET", "/api/v1/snapshot",
                                        cookie=cookie)
        doc = json_of(raw) or {}
        out = {
            "status": status,
            "keys": sorted(doc.keys()) if isinstance(doc, dict) else [],
            "web_status": doc.get("web_status") if isinstance(doc, dict) else None,
            "api_status": doc.get("api_status") if isinstance(doc, dict) else None,
            "stale": doc.get("stale") if isinstance(doc, dict) else None,
            "batch_count": doc.get("batch_count") if isinstance(doc, dict) else None,
            "collector_uptime_seconds": doc.get("collector_uptime_seconds")
            if isinstance(doc, dict) else None,
            "snapshot_version": doc.get("snapshot_version")
            if isinstance(doc, dict) else None,
        }
        print(json.dumps(out, sort_keys=True))
        return 0
    status, _headers, raw = request(
        args.port, "GET", "/api/v1/diagnostics/timeline?limit=10", cookie=cookie)
    doc = json_of(raw) or {}
    probes = doc.get("probes") if isinstance(doc, dict) else None
    out = {
        "status": status,
        "probes": probes if isinstance(probes, dict) else None,
        "raw": None if isinstance(probes, dict) else raw[:200].decode("utf-8", "replace"),
    }
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())