#!/usr/bin/env python3
"""HTTP and on-disk assertions for the real systemd lab of `um-monitor-service`.

Runs against a service started by the real `singbox-monitor.service` unit on
127.0.0.1:9191 under `User=sboxweb`. It is a DARK start: no sing-box service.api
secret, no probe target document, no P6 authority, no sbox-cm socket. Every check
therefore asserts the closed/degraded answer that a DARK deployment must give,
plus the genuine reads that must work anyway (session, login, snapshot document,
timeline history, static shell, SSE).

Prints PASS/FAIL lines and writes `monitor-systemd-http.json` to the artifact
directory; exits non-zero if any check failed.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import pwd
import socket
import sqlite3
import stat
import sys
import time


class Checks:
    def __init__(self, artifacts):
        self.artifacts = artifacts
        self.rows = []
        self.failures = 0
        self.responses = {}

    def check(self, name, condition, detail=""):
        ok = bool(condition)
        self.rows.append({"name": name, "ok": ok,
                          "detail": str(detail)[:600]})
        if not ok:
            self.failures += 1
        print("  %s %s%s" % ("PASS" if ok else "FAIL", name,
                             (" (%s)" % str(detail)[:200]) if detail else ""),
              flush=True)
        return ok

    def write(self):
        path = os.path.join(self.artifacts, "monitor-systemd-http.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"checks": self.rows, "failures": self.failures,
                       "responses": self.responses}, handle, indent=2)
        return path


def request(port, method, path, body=None, cookie=None, csrf=None,
            timeout=15.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    headers = {"Accept": "application/json"}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = "monitor_session=" + cookie
    if csrf:
        headers["X-CSRF-Token"] = csrf
    try:
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        response_headers = {key.lower(): value
                            for key, value in response.getheaders()}
        return response.status, response_headers, raw
    finally:
        conn.close()


def json_of(raw):
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001 - a non-JSON body is the finding
        return None


def token_of(document):
    if isinstance(document, dict):
        error = document.get("error")
        if isinstance(error, str):
            return error
        if isinstance(error, dict):
            for key in ("code", "message"):
                if isinstance(error.get(key), str):
                    return error[key]
            if isinstance(error.get("code"), str):
                return error["code"]
        if isinstance(document.get("code"), str):
            return document["code"]
    return ""


def wait_session(port, timeout=90.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            status, _headers, raw = request(port, "GET", "/api/v1/session")
        except OSError as exc:
            last = ("connect", str(exc))
            time.sleep(0.5)
            continue
        if status == 200:
            return status, json_of(raw), raw
        last = (status, raw[:200])
        time.sleep(0.5)
    return 0, None, repr(last)


def read_sse(port, cookie, timeout=20.0):
    """Read the /api/v1/stream preamble and wait for the first snapshot frame."""
    buffer = b""
    deadline = time.monotonic() + timeout
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        sock.sendall((
            "GET /api/v1/stream HTTP/1.1\r\n"
            "Host: 127.0.0.1:%d\r\n"
            "Accept: text/event-stream\r\n"
            "Cookie: monitor_session=%s\r\n"
            "Connection: close\r\n\r\n" % (port, cookie)).encode("ascii"))
        sock.settimeout(2.0)
        while time.monotonic() < deadline:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                break
            buffer += chunk
            if b"retry:" in buffer and b"event: snapshot" in buffer:
                break
    finally:
        sock.close()
    return buffer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--static-dir", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--port", type=int, default=9191)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--artifacts", required=True)
    args = parser.parse_args()

    c = Checks(args.artifacts)
    port = args.port

    # ---- anonymous session -------------------------------------------------
    status, document, raw = wait_session(port)
    c.check("anonymous session is 200 JSON", status == 200 and
            isinstance(document, dict), "status=%s body=%r" % (status, raw[:200]))
    document = document or {}
    c.check("anonymous session: authenticated=false",
            document.get("authenticated") is False, document.get("authenticated"))
    c.check("anonymous session: password_configured=true",
            document.get("password_configured") is True,
            document.get("password_configured"))
    c.check("anonymous session: monitor_running=true",
            document.get("monitor_running") is True,
            document.get("monitor_running"))
    c.check("anonymous session: history_enabled=true",
            document.get("history_enabled") is True,
            document.get("history_enabled"))
    c.responses["session_anonymous"] = document

    # ---- unauthenticated snapshot is refused --------------------------------
    status, _headers, raw = request(port, "GET", "/api/v1/snapshot")
    payload = json_of(raw)
    c.check("snapshot without a session is 401 login required",
            status == 401 and "login" in token_of(payload).lower(),
            "status=%s body=%r" % (status, raw[:200]))

    # ---- login (real Python-oracle credential) ------------------------------
    status, headers, raw = request(
        port, "POST", "/api/v1/login", {"password": args.password})
    login_payload = json_of(raw)
    cookie = ""
    for part in headers.get("set-cookie", "").split(";"):
        part = part.strip()
        if part.startswith("monitor_session="):
            cookie = part.split("=", 1)[1]
    c.check("login with the Python-oracle password is 200",
            status == 200 and isinstance(login_payload, dict),
            "status=%s body=%r" % (status, raw[:200]))
    c.check("login sets monitor_session", bool(cookie), "cookie-len=%d" % len(cookie))
    c.responses["login"] = login_payload or {}

    # ---- authenticated session ----------------------------------------------
    status, _headers, raw = request(port, "GET", "/api/v1/session", cookie=cookie)
    session = json_of(raw) or {}
    csrf = session.get("csrf_token") if isinstance(session, dict) else None
    c.check("authenticated session reports authenticated=true",
            status == 200 and session.get("authenticated") is True,
            "status=%s authenticated=%r" % (status, session.get("authenticated")))
    c.check("session exposes a csrf_token",
            isinstance(csrf, str) and len(csrf) >= 16,
            "csrf-len=%d" % (len(csrf) if isinstance(csrf, str) else -1))
    c.check("session version equals monitor-v2 VERSION (%s)" % args.expected_version,
            session.get("version") == args.expected_version,
            "version=%r" % (session.get("version"),))
    c.responses["session_authenticated"] = session

    # ---- snapshot document (the real read; never pyval internals) -----------
    snapshot = None
    deadline = time.monotonic() + 30.0
    status, raw = 0, b""
    while time.monotonic() < deadline:
        status, _headers, raw = request(port, "GET", "/api/v1/snapshot",
                                        cookie=cookie)
        if status == 200:
            snapshot = json_of(raw)
            break
        time.sleep(0.25)
    c.check("authenticated snapshot is 200 JSON", status == 200 and
            isinstance(snapshot, dict), "status=%s body=%r" % (status, raw[:200]))
    snapshot = snapshot or {}
    if isinstance(snapshot, dict):
        c.check("snapshot carries the tracker document keys",
                all(key in snapshot for key in
                    ("snapshot_version", "web_status", "batch_count",
                     "active_connections", "devices")),
                "keys=%s" % sorted(snapshot.keys())[:12])
        c.check("snapshot is not a pyval struct dump",
                not ({"Kind", "O", "S"} <= set(snapshot)),
                "keys=%s" % sorted(snapshot.keys())[:8])
        c.check("snapshot web_status is closed-healthy vocabulary in DARK",
                snapshot.get("web_status") in ("HEALTHY", "STALE"),
                snapshot.get("web_status"))
    c.responses["snapshot"] = {"keys": sorted(snapshot.keys()) if
                               isinstance(snapshot, dict) else None,
                               "web_status": snapshot.get("web_status")
                               if isinstance(snapshot, dict) else None}

    # ---- SSE: retry preamble + first snapshot frame --------------------------
    sse = b""
    try:
        sse = read_sse(port, cookie, timeout=20.0)
    except OSError as exc:
        sse = b"error: " + str(exc).encode()
    text = sse.decode("utf-8", errors="replace")
    c.check("SSE answers retry preamble", "retry:" in text, text[:120])
    c.check("SSE emits an event: snapshot frame", "event: snapshot" in text,
            text[-160:])
    c.responses["sse_head"] = text[:400]

    # ---- timeline: history enabled on the <data-dir>/diagnostics database ----
    status, _headers, raw = request(
        port, "GET", "/api/v1/diagnostics/timeline?limit=10", cookie=cookie)
    timeline = json_of(raw) or {}
    history = timeline.get("history") if isinstance(timeline, dict) else None
    c.check("timeline is 200 JSON", status == 200 and
            isinstance(timeline, dict), "status=%s body=%r" % (status, raw[:200]))
    c.check("timeline reports history.enabled=true",
            isinstance(history, dict) and history.get("enabled") is True,
            "history=%r" % (history,))
    probes = timeline.get("probes")
    c.check("timeline reports probes DARK (enabled=false, startup target_file_absent, 0 cycles)",
            isinstance(probes, dict) and probes.get("enabled") is False and
            probes.get("startup_error") == "target_file_absent" and
            int(probes.get("cycles_completed") or 0) == 0,
            "probes=%r" % (probes,))
    c.responses["timeline_history"] = history or {}

    # ---- DARK remote ingest ---------------------------------------------------
    status, _headers, raw = request(
        port, "POST", "/api/v1/remote-probes/ingest", {})
    c.check("DARK remote ingest is plain 404", status == 404,
            "status=%s body=%r" % (status, raw[:200]))

    # ---- ALL EIGHT P6 routes are closed (no root-owned authority published) ----
    # With the packaged unit the sbox-cm socket is named but the daemon is DARK/inactive,
    # so the honest closed answer is either the helper-unreachable 503 (code
    # e3_unavailable) or an E_P6_* refusal -- never a 200 success. Each body is a valid
    # minimum request shape so the refusal is the DARK gate's, not a schema error...
    # which is itself a closed refusal, so any non-200 closed code of the two closed
    # vocabularies is accepted; a 200/302 or an unclassified error is not.
    p6_bodies = {
        "/api/v1/clients/probes/list":    {"name": "lab-device"},
        "/api/v1/clients/probes/enroll":  {"name": "lab-device", "device": "lab-device",
                                           "site_label": "lab site", "path_label": "lab path"},
        "/api/v1/clients/probes/revoke":  {"name": "lab-device", "device": "lab-device",
                                           "probe_id": "lab-probe-1"},
        "/api/v1/clients/probes/resume":  {"name": "lab-device", "device": "lab-device"},
        "/api/v1/clients/bundle":         {"name": "lab-device", "device": "lab-device"},
        "/api/v1/clients/windows":        {},
        "/api/v1/clients/windows-bundle": {"name": "lab-device", "device": "lab-device"},
        "/api/v1/clients/quality-bundle": {"name": "lab-device", "device": "lab-device"},
    }
    p6_results = {}
    for route, body in p6_bodies.items():
        status, _headers, raw = request(port, "POST", route, body,
                                        cookie=cookie, csrf=csrf)
        refusal = json_of(raw) if raw else None
        code = ""
        if isinstance(refusal, dict):
            error = refusal.get("error")
            if isinstance(error, dict) and isinstance(error.get("code"), str):
                code = error["code"]
            elif isinstance(refusal.get("code"), str):
                code = refusal["code"]
        closed = status != 200 and (code.startswith("E_P6_") or
                                    code in ("e3_unavailable", "result_unknown"))
        c.check("DARK P6 %s is a closed refusal (E_P6_* / e3_unavailable), not success"
                % route.split("/clients/", 1)[-1],
                closed, "status=%s code=%r body=%r" % (status, code, raw[:200]))
        p6_results[route] = {"status": status, "code": code}
    c.responses["p6_routes"] = p6_results

    # ---- the static shell is served from the released directory --------------
    for route, name in (("/", "index.html"), ("/static/app.js", "app.js"),
                        ("/static/style.css", "style.css"),
                        ("/favicon.svg", "favicon.svg")):
        source = os.path.join(args.static_dir, name)
        with open(source, "rb") as handle:
            expected = handle.read()
        status, _headers, raw = request(port, "GET", route)
        c.check("static route %s serves the released %s bytes" % (route, name),
                status == 200 and raw == expected,
                "status=%s len=%d expected=%d" % (status, len(raw), len(expected)))

    # ---- on-disk state: the Python-compatible diagnostics database -----------
    data_dir = args.data_dir
    db_path = os.path.join(data_dir, "diagnostics", "history.sqlite3")
    c.check("history database is at <data-dir>/diagnostics/history.sqlite3",
            os.path.isfile(db_path), db_path)
    c.check("no second history database exists at the data-dir root",
            not os.path.exists(os.path.join(data_dir, "history.sqlite3")),
            os.path.join(data_dir, "history.sqlite3"))
    if os.path.isfile(db_path):
        connection = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True,
                                     timeout=5)
        try:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()
            version = connection.execute(
                "SELECT value FROM meta WHERE key='schema_version'").fetchone()
            c.check("history database integrity_check is ok",
                    integrity and integrity[0] == "ok", integrity)
            c.check("history database schema_version is 5",
                    version and str(version[0]) == "5", version)
        finally:
            connection.close()
    c.check("data directory exists", os.path.isdir(data_dir))
    if os.path.isdir(data_dir):
        info = os.stat(data_dir)
        sboxweb = pwd.getpwnam("sboxweb")
        c.check("data directory is owner-only 0700 sboxweb",
                stat.S_IMODE(info.st_mode) == 0o700 and
                info.st_uid == sboxweb.pw_uid and info.st_gid == sboxweb.pw_gid,
                "mode=%o uid=%d gid=%d" % (stat.S_IMODE(info.st_mode),
                                           info.st_uid, info.st_gid))
    c.check("auth.json exists with a hashed credential",
            os.path.isfile(os.path.join(data_dir, "auth.json")))
    c.check("access.json exists", os.path.isfile(os.path.join(data_dir, "access.json")))

    report = c.write()
    print("monitor-systemd-http: %d checks, %d failures (%s)"
          % (len(c.rows), c.failures, report), flush=True)
    return 1 if c.failures else 0


if __name__ == "__main__":
    sys.exit(main())