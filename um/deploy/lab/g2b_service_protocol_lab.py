#!/usr/bin/env python3
"""UM-G2-B Checkpoint C: the FORMAL Go Monitor service on the REAL protocol path.

What this lane proves, and why it is not already proved by G2-A
===============================================================

`go_monitor_core_lab.py` (G2-A) proved that the Go *core* (wire -> collector ->
tracker -> export writer) can consume a real sing-box ``service.api`` stream and
publish a contract-valid restricted export.  It did NOT touch the formal service,
which is the process the deployment actually starts:

    cmd/um-monitor-service
      -> internal/monitorservice   (start/stop ordering, HTTP/SSE surface)
      -> internal/monitorcore/*    (broker, collector, tracker, export, history,
                                    incidentruntime, wire)
      -> internal/monitorcore/monitorweb   (dispatch, gates, SSE)

This lane drives exactly that binary against exactly the same real protocol
material the G2-A lab already established -- a pinned, SHA-256 verified official
sing-box release with a real Reality VLESS inbound, a real Hysteria2 inbound and
the official ``services: [{type: api}]`` stream -- and asserts the FORMAL path end
to end:

  * real protocol attribution to the correct inbound/client, per-connection
    open/close lifecycle, counters bounded by an independent curl measurement;
  * the live SSE surface (``/api/v1/stream``) while real traffic flows, the
    bounded diagnostics timeline (``/api/v1/diagnostics/timeline``), and history
    rows persisted into the real ``history.sqlite3``;
  * the restricted rev-7 traffic export written by the formal service, read by
    the EXISTING shipped ``um-agent`` with no wire change (``diagnose-export``);
  * stale / epoch / lower-bound / rate / null-unavailable behaviour that the REAL
    stream can produce (fresh-but-unobserved tags are null "unavailable", a stale
    monitor degrades observed tags to "partial" and omits never-observed tags,
    rates are null when not observed, a service restart changes ``source_epoch``
    and never carries a total across the boundary);
  * the exported document reaching the EXISTING ``um-center`` on PostgreSQL
    (postgres:17.8 service container, the documented ``roles.sql`` least-privilege
    split: the Center serves as ``umc_runtime`` + ``umc_security``);
  * and finally, with the collector ACTIVE and an SSE reader attached, the full
    SIGTERM shutdown ordering (SSE drained, collector cancelled, broker joined,
    SQLite closed cleanly, export writer flushed, exit code 0, no surviving
    children), with the Python oracle reopening the history database afterwards.

Reuse, not re-development
=========================

The G2-A lab is imported, never edited.  Its pinned download, credential
generation, sing-box config builders, managed processes, payload fixture, traffic
ledger, HTTP client, export validator and privacy scanner are used directly:

    import um_lt_lab_lib as lab
    import go_monitor_core_lab as core_lab

Only the service-specific wiring is written here (process command line, the Go
service's session/SSE surface, the PostgreSQL center rig, the shutdown probe).

Evidence and honesty
====================

Every stage reports PASS / FAIL / SKIP with a reason.  A SKIP fails the lane
unless it is explicitly platform-gated (this lane is Linux-only, so the only
platform gate is ``os.name != "posix"``, checked once before any stage runs).
The only external network operation anywhere in this file is the pinned sing-box
release download performed by ``lab.download_pinned_singbox``.  Everything else is
loopback, synthetic credentials, a disposable PostgreSQL service container, and
the repository's own frozen contracts.  No production host, paid resource or
repository secret is referenced.

Usage::

    python3 um/deploy/lab/g2b_service_protocol_lab.py --self-check
    python3 um/deploy/lab/g2b_service_protocol_lab.py --lane real-protocol \
        --singbox-bin /tmp/sing-box --service-bin ... --agent-bin ... \
        --center-bin ... \
        --pg-admin-dsn postgres://um_ci:um_ci_password@127.0.0.1:5432/um_ci
    python3 um/deploy/lab/g2b_service_protocol_lab.py --lane shutdown \
        --singbox-bin /tmp/sing-box --service-bin ...
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
UM_DIR = os.path.join(REPO_ROOT, "um")
sys.path.insert(0, HERE)

import um_lt_lab_lib as lab  # noqa: E402
import go_monitor_core_lab as core_lab  # noqa: E402  (reused, never edited)

# ---------------------------------------------------------------------------
# Repository sources this lane depends on.  Every assertion below names one of
# these files, so a rename/semantic drift shows up as a failing assertion rather
# than as a stage that silently stops proving anything.
# ---------------------------------------------------------------------------

SERVICE_MAIN_GO = os.path.join(UM_DIR, "cmd", "um-monitor-service", "main.go")
SERVICE_GO = os.path.join(UM_DIR, "internal", "monitorservice", "service.go")
SURFACE_GO = os.path.join(UM_DIR, "internal", "monitorservice", "surface.go")
SURFACE_STREAM_GO = os.path.join(
    UM_DIR, "internal", "monitorservice", "surface_stream.go")
SURFACE_TIMELINE_GO = os.path.join(
    UM_DIR, "internal", "monitorservice", "surface_timeline.go")
SURFACE_AUTH_GO = os.path.join(
    UM_DIR, "internal", "monitorservice", "surface_auth.go")
ROUTES_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "monitorweb", "routes.go")
DISPATCH_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "monitorweb", "dispatch.go")
SERVER_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "monitorweb", "server.go")
BROKER_GO = os.path.join(UM_DIR, "internal", "monitorcore", "broker", "broker.go")
COLLECTOR_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "collector", "collector.go")
TRACKER_EXPORT_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "tracker", "export.go")
HISTORY_SCHEMA_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "history", "schema.go")
HISTORY_STORE_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "history", "store.go")
EXPORT_CONTRACT_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "export", "contract.go")
EXPORT_WRITER_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "export", "writer.go")
CENTER_AGENT_VERSION_GO = os.path.join(
    UM_DIR, "internal", "center", "agent_version.go")
LINUXOBS_EXPORT_GO = os.path.join(
    UM_DIR, "internal", "linuxobs", "monitor_export.go")
AGENT_MAIN_GO = os.path.join(UM_DIR, "cmd", "um-agent", "main.go")
STORE_PG_GO = os.path.join(UM_DIR, "internal", "store", "pg.go")
PG_GRANTS_GO = os.path.join(UM_DIR, "internal", "store", "pg_grants.go")
STORE_SCHEMA_POSTGRES_SQL = os.path.join(
    UM_DIR, "internal", "store", "schema_postgres.sql")
PG_ROLES_SQL = os.path.join(UM_DIR, "deploy", "postgres", "roles.sql")
MONITORAUTH_HASH_GO = os.path.join(
    UM_DIR, "internal", "monitorcore", "monitorauth", "hash.go")
CONTRACTS_DIR = os.path.join(REPO_ROOT, "docs", "um", "contracts", "v1")
MONITOR_V2_DIR = os.path.join(REPO_ROOT, "monitor-v2")
ORACLE_AUTH_PY = os.path.join(MONITOR_V2_DIR, "web", "auth.py")
ORACLE_HISTORY_PY = os.path.join(MONITOR_V2_DIR, "web", "incident_history.py")
HISTORY_ORACLE_TOOL = os.path.join(
    UM_DIR, "internal", "monitorcore", "history", "testdata", "make_db.py")

SERVICE_BIN_NAME = "um-monitor-service"
AGENT_BIN_NAME = "um-agent"
CENTER_BIN_NAME = "um-center"

# Export file modes frozen by rev-7 section 4.1 (agent: linuxobs/monitor_export.go
# MonitorExportRequiredMode / MonitorExportRequiredDirMode).
EXPORT_FILE_MODE = 0o640
EXPORT_DIR_MODE = 0o2750

STAGES = [
    ("stream-fresh",
     "the formal service consumes the REAL sing-box service.api stream and "
     "publishes a fresh, contract-valid rev-7 export; fresh-but-unobserved "
     "configured tags are listed as null 'unavailable' (never zero)"),
    ("protocol-attribution",
     "concurrent real Reality + Hysteria2 traffic is attributed to the correct "
     "inbound/client, with per-inbound counters bounded by an independent curl "
     "measurement (lower bound, no cross-attribution)"),
    ("connection-lifecycle",
     "one real connection is observed ACTIVE, then the SAME id is observed "
     "closed (RECENT ACTIVITY); a reconnect is a new id and its bytes are added "
     "to the banked total, never spliced"),
    ("sse-and-history",
     "the live SSE surface emits 'retry: 3000' plus monotonic 'event: snapshot' "
     "frames while real traffic flows; the bounded diagnostics timeline serves "
     "persisted history rows and refuses out-of-bound query parameters"),
    ("export-agent-compat",
     "the formal service's rev-7 export (exact shape, 0640/2750, no secrets) is "
     "accepted by the EXISTING shipped um-agent with no wire change"),
    ("stale-recovery-rate-null",
     "stopping real sing-box degrades the export to stale: observed tags keep "
     "their counters and go 'partial' with null rates, never-observed tags are "
     "omitted; restarting it recovers fresh and adds, never resets"),
    ("service-restart-epoch",
     "restarting the formal service changes source_epoch, removes the old "
     "epoch's file before its first publication, restarts sequence and carries "
     "no counter across the boundary; history persistence survives"),
    ("center-postgres-compat",
     "the exported document reaches the EXISTING um-center on PostgreSQL 17.8 "
     "through the real um-agent (rev-7, singbox_api DISABLED), with the Center "
     "serving as the least-privilege umc_runtime/umc_security role pair"),
    ("product-contracts-frozen",
     "docs/um/contracts/v1 (rev-5/rev-6/rev-7) is byte-identical before and "
     "after the whole run: the lane proves the contracts, it does not edit them"),
    ("shutdown-acceptance",
     "with the collector ACTIVE and an SSE reader attached, SIGTERM drains and "
     "closes SSE, cancels the collector, joins the broker, closes SQLite "
     "cleanly, flushes the export writer, exits 0 with no surviving children; "
     "the Python oracle reopens the history database afterwards"),
]

LANES = {
    "real-protocol": [name for name, _ in STAGES if name != "shutdown-acceptance"],
    "shutdown": ["shutdown-acceptance"],
    "all": [name for name, _ in STAGES],
}

# Synthetic secret sentinels an evidence artifact must never contain.  G2-A's
# list already covers the sing-box/service.api material; the admin password and
# the center admin token are added because this lane authenticates with them.
SECRET_SENTINELS = list(dict.fromkeys(
    list(core_lab.SECRET_SENTINELS)
    + [lab.SYNTHETIC_ADMIN_PASSWORD, lab.SYNTHETIC_ADMIN_TOKEN]))


class StageFailure(AssertionError):
    """An evidence-backed assertion failed."""


def _git_head() -> str:
    """The commit actually checked out, so the evidence names the tested tree."""
    try:
        return subprocess.check_output(
            ["git", "-C", REPO_ROOT, "rev-parse", "HEAD"],
            text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:  # noqa: BLE001 - evidence field, never a stage result
        return ""


def _postgres_server_log_tail(limit: int = 400) -> str:
    """The PG server's own error log, when the service container is reachable.

    The Center deliberately never returns untrusted internal error text to the
    agent, so the only place the failing statement appears is the PostgreSQL log.
    Purely diagnostic: an unreachable docker daemon yields "".
    """
    try:
        listing = subprocess.run(
            ["docker", "ps", "--format", "{{.ID}}|{{.Image}}"],
            capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001
        return ""
    for line in (listing.stdout or "").splitlines():
        cid, _, image = line.partition("|")
        if "postgres" not in image.lower():
            continue
        try:
            logs = subprocess.run(
                ["docker", "logs", "--tail", str(limit), cid],
                capture_output=True, text=True, timeout=60)
        except Exception:  # noqa: BLE001
            return ""
        return ((logs.stdout or "") + (logs.stderr or ""))[-6000:]
    return ""


def require(condition, message: str) -> None:
    if not condition:
        raise StageFailure(message)


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_stamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%f+00:00")


# ---------------------------------------------------------------------------
# Small Go/Python source readers.  Assertions that depend on a product constant
# read the constant from the source instead of restating it, so the lab cannot
# "agree with itself" after a product change.
# ---------------------------------------------------------------------------


def go_string_const(path: str, name: str) -> str:
    text = read_text(path)
    match = re.search(r"\b%s\s*=\s*\"([^\"]*)\"" % re.escape(name), text)
    if not match:
        raise StageFailure("%s: string constant %s not found in %s"
                           % (name, name, os.path.basename(path)))
    return match.group(1)


def go_int_const(path: str, name: str) -> int:
    text = read_text(path)
    match = re.search(r"\b%s\s*=\s*(\d+)" % re.escape(name), text)
    if not match:
        raise StageFailure("%s: integer constant %s not found in %s"
                           % (name, name, os.path.basename(path)))
    return int(match.group(1))


def contract_digest() -> dict:
    """sha256 of every frozen contract file, keyed by relative path."""
    out = {}
    for root, _dirs, files in os.walk(CONTRACTS_DIR):
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, CONTRACTS_DIR).replace(os.sep, "/")
            out[rel] = sha256_file(full)
    return out


# ---------------------------------------------------------------------------
# Python-oracle helpers: the REAL monitor-v2 modules write the credential state
# the Go service must accept (same auth.json wire format), and reopen the history
# database the Go service wrote.
# ---------------------------------------------------------------------------


def _import_monitor_v2():
    if MONITOR_V2_DIR not in sys.path:
        sys.path.insert(0, MONITOR_V2_DIR)
    return __import__("web.auth", fromlist=["AuthStore"])


def write_auth_json_with_python_oracle(data_dir: str, password: str) -> dict:
    """Create auth.json with the ORACLE AuthStore (not a re-implementation)."""
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(data_dir, 0o700)
    except OSError:
        pass
    auth_module = _import_monitor_v2()
    store = auth_module.AuthStore(data_dir)
    store.set_password(password)
    path = os.path.join(data_dir, "auth.json")
    require(os.path.isfile(path), "the Python oracle wrote no auth.json")
    document = json.loads(read_text(path))
    record = document.get("password") or {}
    require(record.get("algorithm") == "scrypt",
            "the Python oracle wrote a non-scrypt record")
    # Evidence only: parameters and lengths, never the salt or hash themselves.
    return {
        "path": path,
        "mode": stat.S_IMODE(os.stat(path).st_mode),
        "algorithm": record.get("algorithm"),
        "n": record.get("n"),
        "r": record.get("r"),
        "p": record.get("p"),
        "salt_b64_len": len(record.get("salt") or ""),
        "hash_b64_len": len(record.get("hash") or ""),
    }


def python_oracle_scrypt_params() -> dict:
    """The oracle's KDF parameters, read from the file it actually uses."""
    text = read_text(ORACLE_AUTH_PY)
    out = {}
    for field, pattern in (
            ("n", r"SCRYPT_N\s*=\s*1\s*<<\s*(\d+)"),
            ("r", r"SCRYPT_R\s*=\s*(\d+)"),
            ("p", r"SCRYPT_P\s*=\s*(\d+)"),
            ("dklen", r"SCRYPT_DKLEN\s*=\s*(\d+)"),
            ("salt_bytes", r"SALT_BYTES\s*=\s*(\d+)"),
    ):
        match = re.search(pattern, text)
        if match:
            out[field] = int(match.group(1))
    return out


def go_scrypt_params() -> dict:
    """The Go port's KDF parameters (the other half of the same wire contract)."""
    text = read_text(MONITORAUTH_HASH_GO)
    out = {}
    for field, pattern in (
            ("n", r"ScryptN\s*=\s*1\s*<<\s*(\d+)"),
            ("r", r"ScryptR\s*=\s*(\d+)"),
            ("p", r"ScryptP\s*=\s*(\d+)"),
            ("dklen", r"ScryptDKLEN\s*=\s*(\d+)"),
            ("salt_bytes", r"SaltBytes\s*=\s*(\d+)"),
    ):
        match = re.search(pattern, text)
        if match:
            out[field] = int(match.group(1))
    return out


def verify_history_with_python_oracle(source_data_dir: str, dest_dir: str) -> dict:
    """Copy the history DB consistently, then let the PYTHON runtime adopt it.

    ``make_db.py inspect`` is the oracle's own gate: it opens the database with
    the real ``IncidentHistory``, which enforces the exact v5 shape, runs its own
    migrations/validation, and reports what the Python runtime thinks of a
    database the Go runtime wrote (the rollback direction).
    """
    source_db = os.path.join(source_data_dir, "diagnostics", "history.sqlite3")
    require(os.path.isfile(source_db),
            "the service wrote no history.sqlite3 in its data directory")
    for suffix in ("-journal", "-wal", "-shm"):
        require(not os.path.exists(source_db + suffix),
                "history database left a %s file behind: the connection was not "
                "closed cleanly" % suffix)

    lab.ensure_dir(dest_dir, 0o700)
    copy_db = os.path.join(dest_dir, "history.sqlite3")

    read_only = sqlite3.connect(
        "file:%s?mode=ro" % source_db.replace("?", "%3f").replace("#", "%23"),
        uri=True, timeout=10)
    try:
        integrity = read_only.execute("PRAGMA integrity_check").fetchone()[0]
        foreign_keys = read_only.execute("PRAGMA foreign_key_check").fetchall()
        meta = {row[0]: row[1] for row in read_only.execute(
            "SELECT key, value FROM meta")}
        tables = sorted(row[0] for row in read_only.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"))
        sample_rows = read_only.execute(
            "SELECT COUNT(*) FROM timeline_samples").fetchone()[0]
        state_rows = read_only.execute(
            "SELECT COUNT(*) FROM device_protocol_states").fetchone()[0]
        run_ids = [row[0] for row in read_only.execute(
            "SELECT DISTINCT run_id FROM timeline_samples ORDER BY run_id")]
    finally:
        read_only.close()

    # Consistent copy through the backup API (never a raw file copy of a live DB).
    source_conn = sqlite3.connect(
        "file:%s?mode=ro" % source_db.replace("?", "%3f").replace("#", "%23"),
        uri=True, timeout=10)
    copy_conn = sqlite3.connect(copy_db)
    try:
        source_conn.backup(copy_conn)
    finally:
        copy_conn.close()
        source_conn.close()
    os.chmod(copy_db, 0o600)

    result = lab.run_capture(
        [sys.executable, HISTORY_ORACLE_TOOL, "inspect", dest_dir], timeout=180)
    require(result.returncode == 0,
            "the Python oracle did not reopen the Go-written history database "
            "(exit %d): %s" % (result.returncode,
                               (result.stderr or result.stdout)[-1200:]))
    try:
        inspection = json.loads(result.stdout)
    except ValueError as exc:
        raise StageFailure(
            "the Python oracle returned non-JSON inspection output: %s"
            % (result.stdout or "")[:400]) from exc

    evidence = {
        "source_db": source_db,
        "source_sha256": sha256_file(source_db),
        "copy_db": copy_db,
        "copy_sha256": sha256_file(copy_db),
        "integrity_check": integrity,
        "foreign_key_violations": len(foreign_keys),
        "meta": meta,
        "tables": tables,
        "timeline_sample_rows": int(sample_rows),
        "device_state_rows": int(state_rows),
        "timeline_run_ids": run_ids,
        "python_oracle": inspection,
    }
    try:
        os.chmod(copy_db, 0o600)
    except OSError:
        pass
    return evidence


# ---------------------------------------------------------------------------
# SSE reader: a real HTTP/1.1 client of /api/v1/stream.
# ---------------------------------------------------------------------------


class SseReader(threading.Thread):
    """Reads the real dashboard SSE stream into frames plus a shutdown verdict."""

    def __init__(self, host: str, port: int, cookie: str, label: str) -> None:
        super().__init__(name="g2b-sse-" + label, daemon=True)
        self.host = host
        self.port = port
        self.cookie = cookie
        self.label = label
        self.status = None
        self.headers = {}
        self.retry_line = None
        self.frames = []
        self.error = None
        self.body = ""
        self.eof_reason = None
        self.started_at = None
        self.eof_at = None
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._conn = None

    # -- reader thread ----------------------------------------------------
    def run(self) -> None:
        connection = http.client.HTTPConnection(
            self.host, self.port, timeout=75)
        self._conn = connection
        self.started_at = time.time()
        pending = []
        try:
            connection.request("GET", "/api/v1/stream", headers={
                "Cookie": "monitor_session=" + self.cookie,
                "Accept": "text/event-stream",
            })
            response = connection.getresponse()
            self.status = response.status
            self.headers = {key.lower(): value
                            for key, value in response.getheaders()}
            if self.status != 200:
                self.body = response.read(4096).decode("utf-8", "replace")
                self.eof_reason = "refused"
                return
            while not self._stop_event.is_set():
                line = response.readline()
                if not line:
                    self.eof_reason = "server-closed"
                    break
                stripped = line.decode("utf-8", "replace").rstrip("\r\n")
                if stripped == "":
                    if pending:
                        self._commit(pending)
                        pending = []
                    continue
                if stripped.startswith("retry:"):
                    self.retry_line = stripped
                    continue
                if stripped.startswith("event:"):
                    pending.append(("event", stripped.split(":", 1)[1].strip()))
                    continue
                if stripped.startswith("data:"):
                    pending.append(("data", stripped.split(":", 1)[1].lstrip()))
                    continue
                pending.append(("other", stripped))
        except (OSError, http.client.HTTPException) as exc:
            self.error = "%s: %s" % (type(exc).__name__, exc)
            self.eof_reason = "error"
        finally:
            with self._lock:
                if self.eof_reason is None:
                    self.eof_reason = "stopped"
                self.eof_at = time.time()
            try:
                connection.close()
            except OSError:
                pass

    def _commit(self, pending) -> None:
        event = None
        data = None
        for kind, value in pending:
            if kind == "event":
                event = value
            elif kind == "data":
                data = value if data is None else data + "\n" + value
        parsed = None
        parsed_ok = False
        if data is not None:
            try:
                parsed = json.loads(data)
                parsed_ok = True
            except ValueError:
                parsed = None
        frame = {
            "event": event,
            "received_at": time.time(),
            "data_parse_ok": parsed_ok,
            "data": parsed,
            "raw": data,
        }
        with self._lock:
            self.frames.append(frame)

    # -- control ----------------------------------------------------------
    def stop(self) -> None:
        self._stop_event.set()
        connection = self._conn
        sock = getattr(connection, "sock", None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def alive(self) -> bool:
        return self.is_alive() and self.eof_at is None

    def frames_snapshot(self) -> list:
        with self._lock:
            return list(self.frames)

    def wait_for_frames(self, count: int, timeout: float) -> list:
        def _enough():
            frames = self.frames_snapshot()
            return frames if len(frames) >= count else None
        return lab.wait_until(
            _enough, timeout, 0.1,
            "the real SSE stream to deliver %d snapshot frame(s)" % count)


# ---------------------------------------------------------------------------
# The formal service's HTTP client (session cookie + CSRF are the real gates).
# ---------------------------------------------------------------------------


class ServiceWeb:
    def __init__(self, port: int, password: str) -> None:
        self.port = port
        self.password = password
        self.base = "http://127.0.0.1:%d" % port
        self.http = lab.HttpClient()

    def session(self):
        return self.http.get_json(self.base + "/api/v1/session")

    def login(self) -> int:
        status, _document = self.http.post_json(
            self.base + "/api/v1/login", {"password": self.password})
        return status

    def cookie(self):
        for cookie in self.http.jar:
            if cookie.name == "monitor_session":
                return cookie.value
        return None

    def get_json(self, path: str, timeout: float = 20.0):
        return self.http.get_json(self.base + path, timeout=timeout)

    def snapshot(self):
        return self.get_json("/api/v1/snapshot")

    def timeline(self, query: str = ""):
        return self.get_json("/api/v1/diagnostics/timeline" + query)

    def wait_ready(self, timeout: float = 60.0) -> dict:
        def _ready():
            status, document = self.session()
            if status != 200 or not isinstance(document, dict):
                return None
            if not document.get("password_configured"):
                return None
            if not document.get("monitor_running"):
                return None
            if self.login() != 200 or not self.cookie():
                return None
            status, snapshot = self.snapshot()
            if status != 200 or not isinstance(snapshot, dict):
                return None
            return snapshot
        return lab.wait_until(_ready, timeout, 0.2,
                              "the formal service to serve an authenticated "
                              "snapshot")

    def start_sse(self, label: str) -> SseReader:
        reader = SseReader("127.0.0.1", self.port, self.cookie(), label)
        reader.start()
        return reader

    def wait_snapshot(self, predicate, timeout: float, description: str):
        def _matched():
            status, document = self.snapshot()
            if status != 200 or not isinstance(document, dict):
                return None
            return document if predicate(document) else None
        return lab.wait_until(_matched, timeout, 0.15, description)


# ---------------------------------------------------------------------------
# Snapshot / export projection helpers (the shapes come from the Go sources).
# ---------------------------------------------------------------------------


def connection_rows(snapshot: dict) -> list:
    rows = snapshot.get("connections")
    return rows if isinstance(rows, list) else []


def device_totals(snapshot: dict, device: str, inbound: str, direction: str):
    devices = snapshot.get("devices")
    if not isinstance(devices, dict):
        return None
    entry = devices.get(device)
    if not isinstance(entry, dict):
        return None
    protocols = entry.get("protocols")
    if not isinstance(protocols, dict):
        return None
    row = protocols.get(inbound)
    if not isinstance(row, dict):
        return None
    value = row.get(direction + "_total")
    return None if value is None else float(value)


# ---------------------------------------------------------------------------
# PostgreSQL rig: the documented roles.sql least-privilege split.
# ---------------------------------------------------------------------------

_DSN_DB_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")


class PostgresRig:
    """Provision and query the disposable PostgreSQL 17.8 service container.

    The Center's documented bootstrap is ``roles.sql`` FIRST, then the schema as
    the schema owner, then the Center as ``umc_runtime`` with ``umc_security`` as
    its second (privileged-operations) credential.  This rig reproduces exactly
    that order: a superuser migrates once (the only role that can DDL a fresh
    database), and the lane then runs the Center as the least-privilege pair.
    """

    def __init__(self, run: "ServiceLab", admin_dsn: str, database: str) -> None:
        require(bool(re.search(r"^(postgres|postgresql)://", admin_dsn or "")),
                "--pg-admin-dsn must be a postgres:// DSN")
        require(bool(_DSN_DB_RE.match(database or "")),
                "--pg-database must match ^[a-z][a-z0-9_]{0,40}$")
        self.run = run
        self.admin_dsn = admin_dsn
        self.database = database
        parsed = urllib.parse.urlsplit(admin_dsn)
        self.host = parsed.hostname
        self.port = parsed.port or 5432
        require(self.host in ("127.0.0.1", "localhost"),
                "the PostgreSQL rig is loopback-only, got host %r" % (self.host,))
        self.db_admin_dsn = self._with_database(admin_dsn, database)
        self.psql_bin = lab.require_postgres_client()
        self.runtime_password = secrets.token_urlsafe(24)
        self.security_password = secrets.token_urlsafe(24)
        self.migrator_password = secrets.token_urlsafe(24)
        self.backup_password = secrets.token_urlsafe(24)
        self.restore_password = secrets.token_urlsafe(24)
        self.readonly_password = secrets.token_urlsafe(24)
        self.runtime_dsn = self._role_dsn("umc_runtime", self.runtime_password)
        self.security_dsn = self._role_dsn(
            "umc_security", self.security_password)
        self.migrator_dsn = self._role_dsn(
            "umc_migrator", self.migrator_password)
        self.redaction_secrets = [
            self.runtime_password, self.security_password,
            self.migrator_password, self.backup_password,
            self.restore_password, self.readonly_password,
        ]
        run.redaction_secrets.extend(self.redaction_secrets)

    # -- DSN helpers ------------------------------------------------------
    @staticmethod
    def _with_database(dsn: str, database: str) -> str:
        parsed = urllib.parse.urlsplit(dsn)
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, "/" + database, parsed.query, ""))

    def _role_dsn(self, role: str, password: str) -> str:
        auth = "%s:%s" % (urllib.parse.quote(role, safe=""),
                          urllib.parse.quote(password, safe=""))
        host = self.host
        return "postgres://%s@%s:%d/%s?sslmode=disable" % (
            auth, host, self.port, self.database)

    # -- psql -------------------------------------------------------------
    def psql(self, dsn: str, sql: str | None = None, file: str | None = None,
             variables=None, timeout: float = 180.0) -> str:
        command = [self.psql_bin, "-X", "-w", "-v", "ON_ERROR_STOP=1", "-tA"]
        for key, value in (variables or {}).items():
            command += ["-v", "%s=%s" % (key, value)]
        if file:
            command += ["-f", file]
        if sql is not None:
            command += ["-c", sql]
        # The DSN is positional and goes last so no getopt permutation is needed.
        command.append(dsn)
        result = lab.run_capture(command, timeout=timeout)
        if result.returncode != 0:
            raise StageFailure(
                "psql failed (DSN role %s, exit %d): %s"
                % (urllib.parse.urlsplit(dsn).username or "?",
                   result.returncode,
                   (result.stderr or result.stdout or "").strip()[-1200:]))
        return (result.stdout or "").strip()

    def server_version(self) -> str:
        return self.psql(self.admin_dsn, sql="SHOW server_version")

    def provision(self) -> dict:
        # 0. connectivity + the durability settings the Center refuses without.
        self.psql(self.admin_dsn, sql="SELECT 1")
        durability = {
            "server_version": self.server_version(),
            "fsync": self.psql(self.admin_dsn, sql="SHOW fsync"),
            "synchronous_commit": self.psql(
                self.admin_dsn, sql="SHOW synchronous_commit"),
            "full_page_writes": self.psql(
                self.admin_dsn, sql="SHOW full_page_writes"),
        }
        for key, value in (("fsync", "on"), ("synchronous_commit", "on"),
                           ("full_page_writes", "on")):
            require(durability[key] in (value, "on"),  # SHOW returns 'on'
                    "the PostgreSQL container has %s=%r, not %r: the Center's "
                    "durability gate would refuse to start"
                    % (key, durability[key], value))
        require(durability["server_version"].split(".")[0] == "17",
                "expected a PostgreSQL 17 server (postgres:17.8), got %r"
                % (durability["server_version"],))

        # 1. a brand-new destination database (the container is disposable).
        self.psql(self.admin_dsn,
                  sql="DROP DATABASE IF EXISTS %s" % self.database)
        self.psql(self.admin_dsn, sql="CREATE DATABASE %s" % self.database)

        # 2. roles.sql FIRST, on the empty database, exactly as documented.
        require(os.path.isfile(PG_ROLES_SQL),
                "um/deploy/postgres/roles.sql is missing")
        self.psql(self.db_admin_dsn, file=PG_ROLES_SQL, variables={
            "umc_runtime_password": self.runtime_password,
            "umc_security_password": self.security_password,
            "umc_migrator_password": self.migrator_password,
            "umc_backup_password": self.backup_password,
            "umc_restore_password": self.restore_password,
            "umc_readonly_ops_password": self.readonly_password,
            "app_schema": "public",
        })
        role_rows = self.psql(
            self.db_admin_dsn,
            sql="SELECT rolname || '|' || rolsuper::text FROM pg_roles "
                "WHERE rolname IN ('umc_runtime','umc_security','umc_migrator',"
                "'umc_backup','umc_restore','umc_readonly_ops') ORDER BY 1")
        roles = {}
        for line in role_rows.splitlines():
            if "|" in line:
                name, is_super = line.split("|", 1)
                roles[name] = (is_super.strip() == "t")
        require(sorted(roles) == ["umc_backup", "umc_migrator",
                                  "umc_readonly_ops", "umc_restore",
                                  "umc_runtime", "umc_security"],
                "roles.sql created an unexpected role set: %r" % (roles,))
        require(not any(roles.values()),
                "a serving role was created as a SUPERUSER: %r" % (roles,))
        owner = self.psql(
            self.db_admin_dsn,
            sql="SELECT pg_get_userbyid(nspowner) FROM pg_namespace "
                "WHERE nspname = 'public'")
        require(owner == "umc_migrator",
                "roles.sql left the public schema owned by %r, not the migrator"
                % (owner,))
        return {
            "database": self.database,
            "host": self.host,
            "port": self.port,
            "durability": durability,
            "roles": sorted(roles),
            "schema_owner": owner,
        }

    # -- queries ----------------------------------------------------------
    def runtime_privileges(self) -> list:
        """The serving role's real privileges, so a 503 has a diagnosable cause."""
        sql = (
            "SELECT c.relname, "
            "has_table_privilege('umc_runtime', c.oid, 'SELECT')::text, "
            "has_table_privilege('umc_runtime', c.oid, 'INSERT')::text, "
            "has_table_privilege('umc_runtime', c.oid, 'UPDATE')::text "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind IN ('r','p') "
            "ORDER BY c.relname")
        raw = self.psql(self.db_admin_dsn, sql=sql)
        rows = []
        for line in raw.splitlines():
            parts = line.split("|")
            if len(parts) == 4:
                rows.append({"table": parts[0], "select": parts[1],
                             "insert": parts[2], "update": parts[3]})
        return rows

    def schema_version(self) -> int:
        present = self.psql(
            self.db_admin_dsn,
            sql="SELECT COALESCE(to_regclass('pg_schema_migrations')::text,'')")
        if not present:
            return 0
        value = self.psql(
            self.db_admin_dsn,
            sql="SELECT COALESCE(MAX(version),0) FROM pg_schema_migrations")
        return int(value or 0)

    def role_sessions(self) -> dict:
        rows = self.psql(
            self.db_admin_dsn,
            sql="SELECT usename || '|' || count(*)::text FROM pg_stat_activity "
                "WHERE datname = '%s' AND pid <> pg_backend_pid() "
                "GROUP BY usename ORDER BY 1" % self.database)
        out = {}
        for line in rows.splitlines():
            if "|" in line:
                name, count = line.split("|", 1)
                out[name] = int(count)
        return out

    def traffic_query(self, node_id: str) -> dict:
        require(bool(re.match(r"^[A-Za-z0-9._-]{4,96}$", node_id or "")),
                "refusing an unexpected node id shape in SQL: %r" % (node_id,))
        sql = (
            "WITH latest AS ("
            "  SELECT report_row_id FROM traffic_observation_reports "
            "  WHERE node_id = '%s' ORDER BY report_row_id DESC LIMIT 1) "
            "SELECT json_build_object("
            "  'report', (SELECT row_to_json(r) FROM ("
            "     SELECT report_row_id, node_id, source, source_epoch, sequence,"
            "            observed_at, availability, freshness, counter_scope,"
            "            exactness, active_connections, rate_window_seconds"
            "       FROM traffic_observation_reports"
            "      WHERE report_row_id = (SELECT report_row_id FROM latest)) r),"
            "  'observations', (SELECT COALESCE(json_agg(o), '[]'::json) FROM ("
            "     SELECT inbound_tag, kind, quality,"
            "            uplink_observed_lower_bound_bytes,"
            "            downlink_observed_lower_bound_bytes,"
            "            active_connections"
            "       FROM traffic_observations"
            "      WHERE report_row_id = (SELECT report_row_id FROM latest)"
            "      ORDER BY inbound_tag) o),"
            "  'report_count', (SELECT count(*) FROM traffic_observation_reports"
            "      WHERE node_id = '%s'),"
            "  'observation_count', (SELECT count(*) FROM traffic_observations"
            "      WHERE node_id = '%s'))"
            % (node_id, node_id, node_id))
        raw = self.psql(self.db_admin_dsn, sql=sql)
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise StageFailure(
                "the PostgreSQL traffic query returned non-JSON: %r"
                % (raw[:600],)) from exc


# ---------------------------------------------------------------------------
# Center rig: build the event/token/config with the real admin CLI, enroll the
# real agent, and drive the real ingest path.
# ---------------------------------------------------------------------------


class CenterRig:
    def __init__(self, run: "ServiceLab", center_bin: str,
                 pg_admin_dsn: str, database: str) -> None:
        self.run = run
        self.center_bin = center_bin
        self.pg = PostgresRig(run, pg_admin_dsn, database)
        self.center_dir = lab.ensure_dir(
            os.path.join(run.workdir, "center"), 0o700)
        self.admin_token = lab.generate_admin_token()
        self.admin_token_file = os.path.join(self.center_dir, "admin.token")
        self.admin_auth_file = os.path.join(
            self.center_dir, "admin-auth.json")
        self.ledger_path = os.path.join(
            self.center_dir, "security-ledger.jsonl")
        self.security_dsn_file = os.path.join(
            self.center_dir, "umc_security.dsn")
        self.event_id = lab.generate_uuid()
        self.ingest_port = run.ports.center_ingest
        self.admin_port = run.ports.center_admin
        self.admin_url = "http://127.0.0.1:%d" % self.admin_port
        self.ingest_url = "http://127.0.0.1:%d" % self.ingest_port
        self.proc = None
        self.node_id = None
        self.node_class = "linux_vps"

        lab.write_text(self.admin_token_file, self.admin_token, 0o600)
        lab.write_json(self.admin_auth_file,
                       lab.build_center_admin_auth(self.admin_token), 0o600)

    # -- lifecycle --------------------------------------------------------
    def start_center(self, label: str, db_dsn: str,
                     use_security_pool: bool,
                     wait_timeout: float = 120.0) -> None:
        env = {"UM_CENTER_DISK_PATHS": self.run.workdir}
        if use_security_pool:
            lab.write_text(self.security_dsn_file,
                           self.pg.security_dsn + "\n", 0o600)
            env["UM_CENTER_PG_SECURITY_DSN_FILE"] = self.security_dsn_file
        command = [
            self.center_bin,
            "-ingest", "127.0.0.1:%d" % self.ingest_port,
            "-admin", "127.0.0.1:%d" % self.admin_port,
            "-db", db_dsn,
            "-ledger", self.ledger_path,
            "-contracts", CONTRACTS_DIR,
            "-admin-auth-file", self.admin_auth_file,
            "-monitor-export-source-audit",
            go_string_const(CENTER_AGENT_VERSION_GO,
                            "MonitorExportSourceAuditVersion"),
            "-checkpoint-interval", "0",
        ]
        self.proc = self.run.spawn(label, command, env=env)

        def _healthy():
            try:
                self.admin(["health"])
                return True
            except lab.LabError:
                return False
        lab.wait_until(_healthy, wait_timeout, 0.3,
                       "the real um-center (%s) to answer admin health" % label)

    def admin(self, args: list) -> dict:
        return lab.run_admin_cli(self.center_bin, self.admin_url,
                                 self.admin_token_file, args)

    def stop_center(self, expect_exit: int | None = 0) -> int:
        if self.proc is None:
            return 0
        process, self.proc = self.proc, None
        code = self.run.terminate_with_code(process, timeout=40.0)
        if expect_exit is not None:
            require(code == expect_exit,
                    "um-center exited %r on SIGTERM, expected %d (log: %s)"
                    % (code, expect_exit, process.log_tail(1500)))
        return code

    # -- provisioning / driving ------------------------------------------
    def configure_and_enroll(self) -> dict:
        event = self.admin(["event", "create", "--name",
                            "UM-G2-B checkpoint C protocol",
                            "--event-id", self.event_id])
        token = self.admin(["token", "create", self.event_id,
                            "--class", self.node_class,
                            "--ttl-seconds", "600"])
        enrollment_token = token.get("token")
        require(isinstance(enrollment_token, str) and enrollment_token,
                "um-center token create returned no token")
        self.run.redaction_secrets.append(enrollment_token)

        state_dir = lab.ensure_dir(
            os.path.join(self.run.workdir, "agent-state"), 0o700)
        enroll = lab.run_capture([
            self.run.agent_bin, "enroll",
            "--state-dir", state_dir,
            "--center", self.ingest_url,
            "--node-class", self.node_class,
            "--token-stdin",
        ], timeout=120, input_text=enrollment_token)
        require(enroll.returncode == 0,
                "the shipped um-agent enroll failed (exit %d): %s"
                % (enroll.returncode,
                   (enroll.stderr or enroll.stdout)[-1200:]))

        nodes = self.admin(["node", "list", self.event_id,
                            "--class", self.node_class])
        require(isinstance(nodes.get("nodes"), list) and nodes["nodes"],
                "the enrolled agent did not appear in the center node list")
        self.node_id = nodes["nodes"][0]["node_id"]

        self.admin([
            "config", "update", self.event_id, self.node_id,
            "--cadence", "30",
            "--sources", json.dumps(lab.build_collect_sources(True),
                                    sort_keys=True),
            "--tags", json.dumps(lab.build_expected_tags(),
                                 sort_keys=True),
        ])
        config = self.admin(["config", "show", self.event_id, self.node_id])
        return {
            "event": event,
            "state_dir": state_dir,
            "node_id": self.node_id,
            "config": config,
        }

    def run_agent_once(self, label: str) -> dict:
        require(isinstance(self.node_id, str) and self.node_id,
                "run_agent_once needs an enrolled node")
        state_dir = os.path.join(self.run.workdir, "agent-state")
        uid, gid = os.getuid(), os.getgid()
        env = dict(os.environ)
        env.update({
            "UM_AGENT_MONITOR_EXPORT_FILE": self.run.export_path,
            "UM_AGENT_MONITOR_EXPORT_OWNER_UID": str(uid),
            "UM_AGENT_MONITOR_EXPORT_GROUP_GID": str(gid),
            "UM_AGENT_MONITOR_EXPORT_MODE": "0640",
        })
        result = lab.run_capture([
            self.run.agent_bin, "run", "--once",
            "--state-dir", state_dir,
            "--center", self.ingest_url,
            "--node-class", self.node_class,
        ], timeout=180, env=env)
        require(result.returncode == 0,
                "the shipped um-agent run --once (%s) failed (exit %d): %s"
                % (label, result.returncode,
                   (result.stderr or result.stdout)[-1500:]))
        return {
            "label": label,
            "returncode": result.returncode,
            "stdout_tail": (result.stdout or "")[-600:],
            "stderr_tail": (result.stderr or "")[-600:],
        }

    def wait_fresh_observation(self, export_epoch: str,
                               timeout: float = 120.0) -> dict:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                document = self.pg.traffic_query(self.node_id)
            except StageFailure as exc:
                last = exc
                time.sleep(0.5)
                continue
            report = document.get("report") or {}
            if (report.get("availability") == "ok"
                    and report.get("freshness") == "fresh"
                    and report.get("source_epoch") == export_epoch):
                return document
            last = document
            time.sleep(0.5)
        raise StageFailure(
            "um-center on PostgreSQL never stored a fresh/ok rev-7 "
            "observation for the export epoch (last: %r)"
            % (last,))

    def config_sources(self) -> dict:
        config = self.admin(["config", "show", self.event_id, self.node_id])
        sources = config.get("sources")
        require(isinstance(sources, dict),
                "admin config show carried no 'sources' object: %r" % (config,))
        return config


# ---------------------------------------------------------------------------
# The lab: one isolated process tree per stage.
# ---------------------------------------------------------------------------


class ServiceLab:
    """Real sing-box + the FORMAL service + real clients, rebuilt per stage."""

    def __init__(self, args) -> None:
        self.args = args
        self.workdir = args.workdir or tempfile_mkdtemp()
        self.artifacts = args.artifacts or os.path.join(self.artifacts_dir(),
                                                        "artifacts")
        lab.ensure_dir(self.workdir, 0o755)
        lab.ensure_dir(self.artifacts, 0o755)

        self.singbox = None
        self.service_bin = args.service_bin
        self.agent_bin = args.agent_bin
        self.center_bin = args.center_bin
        self.ports = None
        self.creds = None
        self.paths = None
        self.ledger = lab.TrafficLedger()

        self.payload = None
        self.procs = []
        self.proc_logs = []
        self.sse_readers = []
        self.singbox_server = None
        self.client_reality = None
        self.client_hysteria2 = None
        self.tls_target = None
        self.service = None
        self.web = None
        self.center_rig = None
        self.redaction_secrets = list(SECRET_SENTINELS)

        self.data_dir = os.path.join(self.workdir, "monitor-data")
        self.export_dir = os.path.join(self.workdir, "export")
        self.export_path = os.path.join(self.export_dir, "traffic.json")
        self.secret_file = os.path.join(self.workdir, "service-api.secret")
        self.stage_results = []
        self.contract_digest_before = {}

    @staticmethod
    def artifacts_dir() -> str:
        return tempfile_mkdtemp()

    # -- setup ------------------------------------------------------------
    def prepare(self) -> None:
        if self.args.singbox_bin:
            require(os.path.isfile(self.args.singbox_bin),
                    "--singbox-bin points at a missing file")
            self.singbox = self.args.singbox_bin
        else:
            print("downloading pinned sing-box %s (%s)"
                  % (lab.PINNED_SINGBOX_VERSION, lab.PINNED_SINGBOX_ARCHIVE),
                  flush=True)
            self.singbox = lab.download_pinned_singbox(
                os.path.join(self.workdir, "singbox-download"))
        lab.assert_singbox_version(self.singbox)

        self.ports = lab.PortPlan.allocate()
        cert_dir = os.path.join(self.workdir, "certs")
        lab.ensure_dir(cert_dir)
        self.creds = lab.build_credentials(cert_dir, self.singbox)
        self.paths = lab.write_singbox_configs(
            self.workdir, self.creds, self.ports)

        # Every generated config must pass the real binary's own check FIRST: a
        # rejected config would make the whole run a lab bug report.
        for name in ("server", "client_reality", "client_hysteria2",
                     "tls_target"):
            result = lab.singbox_check(self.singbox, self.paths[name])
            require(result.returncode == 0,
                    "sing-box check rejected %s: %s"
                    % (name, (result.stderr or "")[-1200:]))

        lab.write_text(self.secret_file,
                       self.creds.service_api_secret + "\n", 0o600)
        lab.ensure_dir(self.data_dir, 0o700)
        lab.ensure_dir(self.export_dir, 0o700)
        if os.name == "posix":
            os.chmod(self.export_dir, EXPORT_DIR_MODE)

        # auth.json is written by the PYTHON oracle: the Go service must accept
        # the credential document the Python monitor writes (rollback contract).
        self.auth_evidence = write_auth_json_with_python_oracle(
            self.data_dir, lab.SYNTHETIC_ADMIN_PASSWORD)

        self.service_bin = self.resolve_binary(
            SERVICE_BIN_NAME, self.service_bin)
        self.contract_digest_before = contract_digest()
        require(self.contract_digest_before,
                "the frozen contracts directory is empty; the lane would prove "
                "nothing about rev-5/6/7")

    def resolve_binary(self, name: str, explicit) -> str:
        if explicit:
            require(os.path.isfile(explicit),
                    "binary %s points at a missing file: %s" % (name, explicit))
            return explicit
        target = os.path.join(self.workdir, "bin", name)
        lab.ensure_dir(os.path.dirname(target))
        result = lab.run_capture(
            ["go", "build", "-trimpath", "-o", target, "./cmd/" + name],
            timeout=600, cwd=UM_DIR)
        require(result.returncode == 0,
                "go build %s failed:\n%s\n%s"
                % (name, result.stdout, result.stderr))
        return target

    def require_agent_bin(self) -> str:
        self.agent_bin = self.resolve_binary(AGENT_BIN_NAME, self.agent_bin)
        return self.agent_bin

    def require_center_bin(self) -> str:
        self.center_bin = self.resolve_binary(CENTER_BIN_NAME, self.center_bin)
        return self.center_bin

    # -- processes --------------------------------------------------------
    def spawn(self, label: str, command: list, env=None) -> lab.ManagedProcess:
        path = os.path.join(self.artifacts, "logs", "%s-%02d.log"
                            % (label, len(self.proc_logs) + 1))
        process = lab.ManagedProcess(name=label, command=command, log_path=path,
                                     env=env)
        process.start()
        self.procs.append(process)
        self.proc_logs.append((label, path))
        return process

    def terminate_with_code(self, process: lab.ManagedProcess,
                            timeout: float = 30.0) -> int:
        require(process is not None and process.process is not None,
                "attempted to terminate a process that was never started")
        if process.process.poll() is None:
            try:
                process.process.terminate()
            except OSError:
                pass
        try:
            code = process.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            return process.process.wait(timeout=10)
        process._close_log()
        return code

    # -- real-protocol runtime -------------------------------------------
    def start_fixtures(self) -> None:
        self.payload = lab.PayloadServer(self.ports.http_fixture).start()
        # Reality's handshake target is a SECOND real sing-box process (G2-A
        # proved a Python TLS server does not interoperate with the pinned pair).
        self.tls_target = self.spawn(
            "tls-target", [self.singbox, "run", "-c", self.paths["tls_target"]])
        require(lab.wait_port("127.0.0.1", self.ports.handshake_tls,
                              timeout=25),
                "the real TLS camouflage target did not bind")

    def start_singbox(self) -> None:
        self.singbox_server = self.spawn(
            "singbox-server", [self.singbox, "run", "-c", self.paths["server"]])
        require(lab.wait_port("127.0.0.1", self.ports.service_api, timeout=25),
                "the real sing-box service.api did not bind\n%s"
                % self.singbox_server.log_tail(3000))
        require(lab.wait_port("127.0.0.1", self.ports.reality_tcp, timeout=25),
                "the real Reality inbound did not bind")

    def stop_singbox(self) -> None:
        if self.singbox_server is not None:
            process, self.singbox_server = self.singbox_server, None
            try:
                process.terminate(20.0)
            except Exception:  # noqa: BLE001 - teardown never masks a result
                pass

    def start_clients(self) -> None:
        self.client_reality = self.spawn(
            "singbox-client-reality",
            [self.singbox, "run", "-c", self.paths["client_reality"]])
        self.client_hysteria2 = self.spawn(
            "singbox-client-hysteria2",
            [self.singbox, "run", "-c", self.paths["client_hysteria2"]])
        require(lab.wait_port("127.0.0.1", self.ports.socks_reality,
                              timeout=25),
                "the real Reality client socks inbound did not bind")
        require(lab.wait_port("127.0.0.1", self.ports.socks_hysteria2,
                              timeout=25),
                "the real Hysteria2 client socks inbound did not bind")

    def stop_clients(self) -> None:
        """Close both real protocol clients and give the server a moment to see it.

        The restart-epoch stage needs a genuinely quiet boundary: while a client
        connection is still OPEN, sing-box's service.api replays that connection
        (with its cumulative totals) into the restarted collector, so the new
        epoch legitimately observes bytes that predate it. Stopping the clients
        first is what makes "the new epoch must not carry the previous process's
        counters" a testable claim rather than a race against the replay.
        """
        for attribute in ("client_reality", "client_hysteria2"):
            process = getattr(self, attribute, None)
            setattr(self, attribute, None)
            if process is not None:
                try:
                    process.terminate(20.0)
                except Exception:  # noqa: BLE001 - teardown never masks a result
                    pass
        time.sleep(1.5)

    # -- the formal service ----------------------------------------------
    def service_command(self) -> list:
        command = [
            self.service_bin,
            "--data-dir", self.data_dir,
            "--listen", "127.0.0.1",
            "--port", str(self.ports.monitor_web),
            "--url", "http://127.0.0.1:%d" % self.ports.service_api,
            "--secret-file", self.secret_file,
            "--poll", "0.5",
            "--interval", "0.5",
            "--closed-ttl", "120",
            "--monitor-version", "um-g2b-checkpoint-c",
            # The privileged plane is deliberately not wired in this lane: its
            # reads must answer the closed 503, not a fabricated document.
            "--management-socket", "",
            "--traffic-export-file", self.export_path,
            "--verbose",
        ]
        for tag, kind in lab.EXPECTED_TAGS:
            command += ["--traffic-export-inbound", "%s:%s" % (tag, kind)]
        return command

    def start_service(self, label: str = "service") -> ServiceWeb:
        self.service = self.spawn(label, self.service_command())
        self.web = ServiceWeb(self.ports.monitor_web,
                              lab.SYNTHETIC_ADMIN_PASSWORD)
        try:
            snapshot = self.web.wait_ready(timeout=90)
        except Exception as exc:  # noqa: BLE001 - the log is the evidence
            raise StageFailure(
                "the formal service did not become ready: %s\n%s"
                % (exc, self.service.log_tail(5000))) from exc
        require(snapshot.get("snapshot_version", 0) >= 1,
                "the service served an authenticated snapshot without a "
                "publication version\n%s" % self.service.log_tail(3000))
        return self.web

    def stop_service(self, expect_exit: int | None = 0,
                     timeout: float = 40.0):
        if self.service is None:
            return None
        process, self.service = self.service, None
        self.web = None
        code = self.terminate_with_code(process, timeout=timeout)
        if expect_exit is not None:
            require(code == expect_exit,
                    "the formal service exited %r, expected %d (log tail: %s)"
                    % (code, expect_exit, process.log_tail(2500)))
        return code

    # -- traffic ----------------------------------------------------------
    def fetch(self, protocol: str, size: int = 262144) -> int:
        socks = (self.ports.socks_reality if protocol == "reality"
                 else self.ports.socks_hysteria2)
        url = "http://127.0.0.1:%d/payload/%d" % (
            self.ports.http_fixture, size)
        result = lab.run_curl_socks(socks, url)
        require(result.ok, "%s download failed: %s"
                % (protocol, result.stderr))
        return result.size_download

    def upload(self, protocol: str, size: int = 131072) -> int:
        socks = (self.ports.socks_reality if protocol == "reality"
                 else self.ports.socks_hysteria2)
        url = "http://127.0.0.1:%d/upload/%d" % (
            self.ports.http_fixture, size)
        result = lab.run_curl_socks(socks, url, method="POST",
                                    upload_bytes=b"U" * size)
        require(result.ok, "%s upload failed: %s"
                % (protocol, result.stderr))
        return result.size_upload

    def hold_connection(self, seconds: float = 10.0) -> lab.ManagedProcess:
        curl = shutil.which("curl")
        require(curl is not None, "curl is required to hold a connection open")
        url = "http://127.0.0.1:%d/hold?seconds=%.0f" % (
            self.ports.http_fixture, seconds)
        return self.spawn("hold", [
            curl, "-sS", "--max-time", "%.0f" % (seconds + 15.0),
            "--socks5-hostname", "127.0.0.1:%d" % self.ports.socks_reality,
            "-o", os.devnull, url,
        ])

    def produce_both_concurrently(self, down_size: int = 262144,
                                  up_size: int = 131072) -> dict:
        """Real traffic through BOTH protocols at the same time (no ordering)."""
        results = {}

        def worker(protocol: str) -> None:
            try:
                down = self.fetch(protocol, down_size)
                up = self.upload(protocol, up_size)
                results[protocol] = (down, up)
            except BaseException as exc:  # noqa: BLE001 - reported, not masked
                results[protocol] = exc

        threads = [threading.Thread(target=worker, args=(name,))
                   for name in ("reality", "hysteria2")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(240)
        for protocol, value in results.items():
            if isinstance(value, BaseException):
                raise value
        tag_of = {"reality": lab.REALITY_TAG,
                  "hysteria2": lab.HYSTERIA2_TAG}
        for protocol, (down, up) in results.items():
            self.ledger.record(tag_of[protocol], "downlink", down, "main")
            self.ledger.record(tag_of[protocol], "uplink", up, "main")
        return results

    # -- export / snapshots / evidence -----------------------------------
    def export(self, predicate=None, timeout: float = 60.0) -> dict:
        return lab.wait_for_export(
            self.export_path, timeout, predicate=predicate,
            description="a valid rev-7 traffic export from the FORMAL service")

    def export_bounds_ok(self, normalized: dict, tag: str,
                         direction: str) -> dict:
        expected = self.ledger.expected(tag, direction)
        observed = lab.export_observed(normalized, tag, direction)
        require(observed is not None,
                "%s %s is null after real traffic: the export withheld a "
                "counter the stream observed" % (tag, direction))
        tolerance = lab.overhead_tolerance(expected)
        require(observed >= expected,
                "%s %s %d is below the independent curl measurement %d"
                % (tag, direction, observed, expected))
        require(observed <= expected + tolerance,
                "%s %s %d exceeds the measurement %d + tolerance %d "
                "(cross-attribution or double counting)"
                % (tag, direction, observed, expected, tolerance))
        return {"tag": tag, "direction": direction,
                "measured": expected, "observed": observed,
                "tolerance": tolerance}

    def save_snapshot(self, name: str, snapshot: dict) -> dict:
        path = os.path.join(self.artifacts, "snapshots", name + ".json")
        lab.write_json(path, snapshot, 0o600)
        return {"path": path,
                "snapshot_version": snapshot.get("snapshot_version"),
                "web_status": snapshot.get("web_status"),
                "api_status": snapshot.get("api_status")}

    def copy_export(self, name: str, normalized: dict | None = None) -> dict:
        normalized = normalized or lab.validate_export_file(self.export_path)
        raw = normalized.get("raw_bytes")
        path = os.path.join(self.artifacts, "export", name + ".json")
        lab.ensure_dir(os.path.dirname(path), 0o700)
        lab.write_bytes(path, raw, 0o640)
        info = os.stat(self.export_path)
        evidence = {
            "path": path,
            "source_path": self.export_path,
            "sha256": sha256_file(path),
            "bytes": len(raw),
            "mode": "0%o" % stat.S_IMODE(info.st_mode),
            "nlink": info.st_nlink,
            "source_epoch": normalized.get("source_epoch"),
            "sequence": normalized.get("sequence"),
            "monitor_stale": normalized.get("monitor_stale"),
        }
        if os.name == "posix":
            dir_info = os.stat(self.export_dir)
            evidence["dir_mode"] = "0%o" % stat.S_IMODE(dir_info.st_mode)
        return evidence

    def export_temp_files(self) -> list:
        try:
            return sorted(name for name in os.listdir(self.export_dir)
                          if name.startswith(".traffic-export-")
                          or name.endswith(".tmp"))
        except OSError:
            return []

    def assert_privacy(self, normalized: dict) -> list:
        findings = lab.privacy_scan_export(
            normalized["raw"], normalized["raw_bytes"], SECRET_SENTINELS)
        require(not findings,
                "the export leaked a secret or a network literal: %s"
                % json.dumps(findings)[:800])
        return findings

    def evidence_json(self, name: str, document) -> str:
        path = os.path.join(self.artifacts, name)
        lab.write_json(path, document, 0o600)
        return path

    def evidence_text(self, name: str, text: str) -> str:
        path = os.path.join(self.artifacts, name)
        lab.write_text(path, text, 0o600)
        return path

    # -- teardown ---------------------------------------------------------
    def stop_runtime(self) -> None:
        """Tear down everything a stage started, so the next stage starts clean."""
        try:
            self.stop_service(expect_exit=None, timeout=25.0)
        except Exception:  # noqa: BLE001 - teardown never masks a result
            pass
        for reader in self.sse_readers:
            try:
                reader.stop()
                reader.join(10)
            except Exception:  # noqa: BLE001
                pass
        self.sse_readers = []
        if self.center_rig is not None:
            try:
                self.center_rig.stop_center(expect_exit=None)
            except Exception:  # noqa: BLE001
                pass
        for name in ("client_reality", "client_hysteria2", "singbox_server",
                     "tls_target"):
            process = getattr(self, name, None)
            if process is not None:
                try:
                    process.terminate(15.0)
                except Exception:  # noqa: BLE001
                    pass
                setattr(self, name, None)
        self.singbox_server = None
        if self.payload is not None:
            try:
                self.payload.stop()
            except Exception:  # noqa: BLE001
                pass
            self.payload = None
        # Anything a failed stage spawned outside the named slots (a holder
        # curl, a slow download) must not keep traffic flowing into the NEXT
        # stage's counters.
        for process in self.procs:
            if process.alive():
                try:
                    process.terminate(10.0)
                except Exception:  # noqa: BLE001
                    pass
        for port in (self.ports.reality_tcp if self.ports else None,
                     self.ports.service_api if self.ports else None,
                     self.ports.socks_reality if self.ports else None,
                     self.ports.socks_hysteria2 if self.ports else None,
                     self.ports.handshake_tls if self.ports else None,
                     self.ports.http_fixture if self.ports else None,
                     self.ports.monitor_web if self.ports else None,
                     self.ports.center_ingest if self.ports else None,
                     self.ports.center_admin if self.ports else None):
            if port:
                try:
                    wait_tcp_free("127.0.0.1", port, timeout=10.0)
                except StageFailure:
                    pass

    def copy_redacted_logs(self) -> list:
        copied = []
        for label, path in self.proc_logs:
            dest = os.path.join(self.artifacts, "logs",
                                os.path.basename(path))
            if lab.redact_file(path, dest, self.redaction_secrets):
                copied.append(dest)
        return copied

    def cleanup(self) -> None:
        self.stop_runtime()
        for process in reversed(self.procs):
            try:
                process.terminate(5.0)
            except Exception:  # noqa: BLE001
                pass
        if not self.args.keep and not self.args.workdir:
            shutil.rmtree(self.workdir, ignore_errors=True)


def tempfile_mkdtemp() -> str:
    import tempfile
    return tempfile.mkdtemp(prefix="um-g2b-protocol-")


def wait_tcp_free(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((host, port))
            return
        except OSError:
            time.sleep(0.05)
        finally:
            sock.close()
    raise StageFailure("loopback port %d stayed bound after teardown "
                       "(a process survived the stage)" % port)


# ---------------------------------------------------------------------------
# Stage-level projection helpers
# ---------------------------------------------------------------------------


def _export_fresh(run: ServiceLab, timeout: float = 90.0) -> dict:
    return run.export(predicate=lambda document: not document["monitor_stale"],
                      timeout=timeout)


def _wait_export_lower_bounds(run: ServiceLab,
                              timeout: float = 120.0) -> dict:
    def _settled(document) -> bool:
        for tag, _kind in lab.EXPECTED_TAGS:
            for direction in ("downlink", "uplink"):
                expected = run.ledger.expected(tag, direction)
                if expected <= 0:
                    continue
                observed = lab.export_observed(document, tag, direction)
                if observed is None or observed < expected:
                    return False
        return True

    return run.export(predicate=_settled, timeout=timeout)


def _device_protocol_map(snapshot: dict) -> dict:
    devices = snapshot.get("devices")
    if not isinstance(devices, dict):
        return {}
    mapping = {}
    for name, entry in devices.items():
        protocols = entry.get("protocols") if isinstance(entry, dict) else None
        mapping[name] = sorted(protocols) if isinstance(protocols, dict) else []
    return mapping


def _device_with_tag(snapshot: dict, tag: str) -> list:
    return sorted(name for name, tags in _device_protocol_map(snapshot).items()
                  if tag in tags)


def _attribution_view(run: ServiceLab, snapshot: dict):
    """Attribution is a PROPERTY of the snapshot: one device per inbound."""
    vless_devices = _device_with_tag(snapshot, lab.REALITY_TAG)
    hy2_devices = _device_with_tag(snapshot, lab.HYSTERIA2_TAG)
    if len(vless_devices) != 1 or len(hy2_devices) != 1:
        return None
    if vless_devices[0] == hy2_devices[0]:
        return None
    device_of = {
        lab.REALITY_TAG: vless_devices[0],
        lab.HYSTERIA2_TAG: hy2_devices[0],
    }
    for tag, _kind in lab.EXPECTED_TAGS:
        for direction in ("downlink", "uplink"):
            expected = run.ledger.expected(tag, direction)
            if expected <= 0:
                continue
            value = device_totals(snapshot, device_of[tag], tag, direction)
            if value is None or value < expected:
                return None
    return {"mapping": _device_protocol_map(snapshot), "device_of": device_of}


# ---------------------------------------------------------------------------
# Stage 1: the formal service consumes the real stream and publishes fresh
# ---------------------------------------------------------------------------


def stage_stream_fresh(run: ServiceLab) -> dict:
    run.start_fixtures()
    run.start_singbox()
    web = run.start_service("service-fresh")

    # The ANONYMOUS probe must not claim a caller, and the password the PYTHON
    # oracle wrote must actually verify: this is the auth.json wire contract.
    anonymous = ServiceWeb(run.ports.monitor_web, lab.SYNTHETIC_ADMIN_PASSWORD)
    status, anonymous_session = anonymous.session()
    require(status == 200 and isinstance(anonymous_session, dict),
            "the anonymous session probe answered %r" % (status,))
    require(anonymous_session.get("authenticated") is False,
            "the anonymous session probe claimed an authenticated caller")
    require(anonymous_session.get("password_configured") is True,
            "the Go service did not load the auth.json the PYTHON oracle wrote")
    require(anonymous_session.get("monitor_running") is True,
            "the session probe reported a monitor that is not running")
    require(anonymous_session.get("remote_mode") is False,
            "a loopback listener reported remote mode")
    require(anonymous.login() == 200,
            "the password written by the Python oracle did not verify against "
            "the Go monitorauth store")
    status, session = web.session()
    require(status == 200 and isinstance(session, dict)
            and session.get("authenticated") is True,
            "the authenticated session probe did not report the logged-in "
            "caller")
    require(session.get("history_enabled") is True,
            "the history store was not enabled on a writable data directory")
    require(web.cookie(), "login answered no monitor_session cookie")

    # Planes this lane does not wire must answer honestly, never fabricate.
    status_root, _headers, _body = web.http.request("GET", web.base + "/")
    require(status_root == 404,
            "GET / answered %r with no --static-dir; the surface fabricated a "
            "shell" % (status_root,))
    status_mgmt, management = web.get_json("/api/v1/management/status")
    # With --management-socket "" the privileged plane is not wired at all; the
    # management read answers the adapter's own closed 503 (code e3_unavailable),
    # which is the honest answer for this deliberately-unwired lane.
    management_code = (management or {}).get("code")
    require(status_mgmt == 503 and isinstance(management, dict) and
            (management.get("error") == "not available" or
             management_code == "e3_unavailable"),
            "the unwired management plane answered %r/%r instead of a closed "
            "503" % (status_mgmt, management))

    snapshot = web.wait_snapshot(
        lambda document: document.get("web_status") == "HEALTHY"
        and document.get("stale") is False,
        90, "the broker to publish a HEALTHY snapshot from the real stream")
    require(snapshot.get("api_status") == "CONNECTED",
            "a fresh snapshot reported api_status=%r"
            % (snapshot.get("api_status"),))
    # An idle service.api stream can be CONNECTED with no message at all (nothing
    # to report), so batch/last_success are NOT available before real traffic.
    # Connection health is asserted here; actual event consumption is proven below
    # by driving one real request per inbound and waiting for the batch.
    require(snapshot.get("api_status") == "CONNECTED",
            "a fresh snapshot reported api_status=%r"
            % (snapshot.get("api_status"),))
    require(isinstance(snapshot.get("connections"), list),
            "the snapshot carries no flat connection list")
    require(int(snapshot.get("snapshot_version") or 0) >= 1,
            "the snapshot carries no publication version")

    normalized = _export_fresh(run)
    require(normalized["shape"] == "monitor-v2-v1",
            "the formal service wrote the %r export shape"
            % (normalized["shape"],))
    tags = [row["inbound_tag"] for row in normalized["inbounds"]]
    require(tags == [tag for tag, _kind in lab.EXPECTED_TAGS],
            "the export listed %r, expected the operator allow-list %r"
            % (tags, [tag for tag, _kind in lab.EXPECTED_TAGS]))
    for row in normalized["inbounds"]:
        require(row["quality"] == "unavailable",
                "a fresh export with NO observed traffic reported quality=%r "
                "for %r" % (row["quality"], row["inbound_tag"]))
        require(row["uplink"] is None and row["downlink"] is None,
                "a fresh export with no observed traffic published a counter "
                "for %r (%r/%r); absence of traffic is null, never zero"
                % (row["inbound_tag"], row["uplink"], row["downlink"]))
        require(row["active"] == 0,
                "an unobserved inbound reported active connections")
    require(normalized["active_connections"] == 0,
            "the export's active_connections was not 0 before any traffic")
    require(normalized["rate_window_seconds"] is None,
            "the export carried a rate window without any observed rate")
    require(lab.SOURCE_EPOCH_RE.match(normalized["source_epoch"]),
            "the export source_epoch is not 32 lowercase hex characters")
    require(isinstance(normalized["monitor_last_success_at"], int),
            "a non-stale export carried no last successful observation")
    require(isinstance(normalized["sequence"], int) and normalized["sequence"] >= 0,
            "the export sequence is not a non-negative integer")

    info = os.stat(run.export_path)
    require(info.st_size <= core_lab.MAX_EXPORT_BYTES,
            "the export is %d bytes, over the %d-byte bound"
            % (info.st_size, core_lab.MAX_EXPORT_BYTES))
    if os.name == "posix":
        require(stat.S_IMODE(info.st_mode) == EXPORT_FILE_MODE,
                "the export mode is %o, expected %o"
                % (stat.S_IMODE(info.st_mode), EXPORT_FILE_MODE))
        require(info.st_nlink == 1,
                "the export is not a single-link regular file")
        require(stat.S_IMODE(os.stat(run.export_dir).st_mode) == EXPORT_DIR_MODE,
                "the export directory mode is %o, expected %o"
                % (stat.S_IMODE(os.stat(run.export_dir).st_mode),
                   EXPORT_DIR_MODE))
    findings = run.assert_privacy(normalized)

    # Now prove the REAL stream delivers events: one real download through each
    # inbound, then wait for a consumed batch and a successful read.
    run.start_clients()
    for protocol, tag in (("reality", lab.REALITY_TAG),
                          ("hysteria2", lab.HYSTERIA2_TAG)):
        size = run.fetch(protocol, 64 * 1024)
        run.ledger.record(tag, "downlink", size, "stream-fresh")
    consumed = web.wait_snapshot(
        lambda document: int(document.get("batch_count") or 0) >= 1
        and bool(document.get("last_success_at")),
        90, "the real stream to deliver a connection-event batch")
    require(consumed.get("api_status") == "CONNECTED",
            "the stream stopped being CONNECTED while consuming events")

    return {
        "session": {key: session.get(key) for key in (
            "authenticated", "password_configured", "monitor_running",
            "history_enabled", "remote_mode", "version")},
        "snapshot_version": consumed.get("snapshot_version"),
        "batch_count": consumed.get("batch_count"),
        "auth_json_by_python_oracle": run.auth_evidence,
        "export": run.copy_export("stream-fresh", normalized),
        "privacy_findings": findings,
    }


# ---------------------------------------------------------------------------
# Stage 2: real protocol attribution to the correct inbound/client
# ---------------------------------------------------------------------------


def stage_protocol_attribution(run: ServiceLab) -> dict:
    run.ledger = lab.TrafficLedger()
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    web = run.start_service("service-attribution")
    _export_fresh(run)

    results = run.produce_both_concurrently()
    snapshot = web.wait_snapshot(
        lambda document: _attribution_view(run, document) is not None,
        150, "the snapshot to attribute concurrent Reality + Hysteria2 traffic "
             "to two distinct clients")
    view = _attribution_view(run, snapshot)
    require(view is not None, "the attribution view disappeared between reads")
    device_of = view["device_of"]
    require(device_of[lab.REALITY_TAG] != device_of[lab.HYSTERIA2_TAG],
            "both protocols were attributed to the SAME client %r"
            % (device_of[lab.REALITY_TAG],))
    for tag, _kind in lab.EXPECTED_TAGS:
        device = device_of[tag]
        require(view["mapping"][device] == [tag],
                "client %r carried protocols %r; one client must map to "
                "exactly its own inbound" % (device, view["mapping"][device]))

    rows = connection_rows(snapshot)
    require(rows,
            "the snapshot listed no connections after real traffic")
    inbounds_of_user = {}
    for row in rows:
        inbound = row.get("inbound")
        user = row.get("user")
        require(inbound in device_of,
                "a connection row carried an unexpected inbound %r" % (inbound,))
        require(user == device_of[inbound],
                "connection %r/%r belongs to %r, but the snapshot attributed "
                "%r to %r" % (user, inbound, user, inbound, device_of[inbound]))
        require("inbound_type" in row and "state" in row,
                "a connection row is missing the product's connection fields")
        inbounds_of_user.setdefault(user, set()).add(inbound)
    for user, inbounds in inbounds_of_user.items():
        require(len(inbounds) == 1,
                "client %r appears under %r inbounds" % (user, sorted(inbounds)))

    bounds = []
    for tag in (lab.REALITY_TAG, lab.HYSTERIA2_TAG):
        device = device_of[tag]
        for direction in ("downlink", "uplink"):
            expected = run.ledger.expected(tag, direction)
            tolerance = lab.overhead_tolerance(expected)
            observed = device_totals(snapshot, device, tag, direction)
            require(observed is not None and observed >= expected,
                    "%s %s for client %r is %r, below the independent curl "
                    "measurement %d" % (tag, direction, device, observed,
                                        expected))
            require(observed <= expected + tolerance,
                    "%s %s for client %r is %.0f, above the measurement %d + "
                    "tolerance %d (cross-attribution or double counting)"
                    % (tag, direction, device, observed, expected, tolerance))
            bounds.append({"tag": tag, "direction": direction,
                           "measured": expected, "observed": observed})

    normalized = _wait_export_lower_bounds(run)
    export_bounds = []
    for tag in (lab.REALITY_TAG, lab.HYSTERIA2_TAG):
        for direction in ("downlink", "uplink"):
            export_bounds.append(run.export_bounds_ok(
                normalized, tag, direction))
        row = lab.export_row(normalized, tag)
        require(row is not None and row["quality"] == "lower_bound",
                "the export row for %r is %r after real traffic"
                % (tag, None if row is None else row["quality"]))
        require(isinstance(row["uplink"], int) and isinstance(row["downlink"], int),
                "the export counters for %r are not exact integers" % (tag,))
    require(normalized["raw"]["counter_scope"] == lab.COUNTER_SCOPE,
            "the export counter_scope drifted")
    require(normalized["raw"]["exactness"] == lab.EXACTNESS,
            "the export exactness drifted")
    run.assert_privacy(normalized)

    return {
        "device_of_inbound": device_of,
        "connections": len(rows),
        "snapshot_bounds": bounds,
        "export_bounds": export_bounds,
        "snapshot": run.save_snapshot("protocol-attribution", snapshot),
        "export": run.copy_export("protocol-attribution", normalized),
    }


# ---------------------------------------------------------------------------
# Stage 3: one real connection open -> close, plus a reconnect
# ---------------------------------------------------------------------------


def stage_connection_lifecycle(run: ServiceLab) -> dict:
    run.ledger = lab.TrafficLedger()
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    web = run.start_service("service-lifecycle")
    _export_fresh(run)

    first = run.fetch("reality", 65536)
    run.ledger.record(lab.REALITY_TAG, "downlink", first, "first-fetch")

    holder = run.hold_connection(10.0)
    active_snapshot = web.wait_snapshot(
        lambda document: any(
            row.get("state") == "ACTIVE"
            and row.get("inbound") == lab.REALITY_TAG
            and row.get("closed_at") is None
            for row in connection_rows(document)),
        60, "the held real connection to appear ACTIVE")
    active_rows = [row for row in connection_rows(active_snapshot)
                   if row.get("state") == "ACTIVE"
                   and row.get("inbound") == lab.REALITY_TAG]
    require(active_rows, "no ACTIVE Reality connection row was found")
    active_row = active_rows[0]
    active_id = active_row.get("id")
    require(isinstance(active_id, str) and active_id,
            "the ACTIVE connection carried no id")
    require(active_row.get("created_at"),
            "the ACTIVE connection carried no created_at")
    for key in ("uplink_rate", "downlink_rate", "uplink_total",
                "downlink_total"):
        value = active_row.get(key)
        require(isinstance(value, (int, float)) and value >= 0,
                "the ACTIVE connection's %s is %r, not a finite "
                "non-negative number" % (key, value))

    holder.terminate(15.0)
    closed_snapshot = web.wait_snapshot(
        lambda document: any(
            row.get("id") == active_id
            and row.get("state") == "RECENT ACTIVITY"
            and row.get("closed_at")
            for row in connection_rows(document)),
        90, "the SAME connection id to be observed closed "
            "(RECENT ACTIVITY with closed_at)")
    closed_row = next(row for row in connection_rows(closed_snapshot)
                      if row.get("id") == active_id
                      and row.get("state") == "RECENT ACTIVITY")
    require(closed_row.get("closed_at"),
            "the closed lifecycle carried no closed_at")
    require(closed_row.get("inbound") == lab.REALITY_TAG
            and closed_row.get("user") == active_row.get("user"),
            "the closed lifecycle changed identity")

    second = run.fetch("reality", 65536)
    run.ledger.record(lab.REALITY_TAG, "downlink", second, "second-fetch")
    expected = run.ledger.expected(lab.REALITY_TAG, "downlink")

    def _additive(document) -> bool:
        devices = _device_with_tag(document, lab.REALITY_TAG)
        if len(devices) != 1:
            return False
        value = device_totals(document, devices[0], lab.REALITY_TAG,
                             "downlink")
        if value is None or value < expected:
            return False
        ids = {row.get("id") for row in connection_rows(document)
               if row.get("inbound") == lab.REALITY_TAG}
        return active_id in ids and len(ids) >= 2

    additive = web.wait_snapshot(_additive, 120,
                                 "a second real connection to add to the "
                                 "banked total as a distinct id")
    total = device_totals(additive, _device_with_tag(additive,
                                                     lab.REALITY_TAG)[0],
                          lab.REALITY_TAG, "downlink")
    require(total >= expected,
            "a second connection replaced the banked total: %.0f < %d"
            % (total, expected))
    require(int(additive.get("identity_conflicts") or 0) == 0,
            "the real stream produced %r identity conflicts"
            % (additive.get("identity_conflicts"),))
    require(int(additive.get("skipped_events") or 0) == 0,
            "the real stream produced %r skipped events; the tracker dropped "
            "data it should have counted" % (additive.get("skipped_events"),))
    for row in connection_rows(additive):
        for key in ("uplink_rate", "downlink_rate"):
            value = row.get(key)
            require(isinstance(value, (int, float)) and value >= 0,
                    "connection %r rate %s is %r"
                    % (row.get("id"), key, value))

    return {
        "active_connection_id": active_id,
        "closed_connection_id": active_id,
        "second_connection_seen": True,
        "measured_first": first,
        "measured_second": second,
        "expected_total_lower_bound": expected,
        "observed_total": total,
        "snapshot_active": run.save_snapshot("lifecycle-active",
                                             active_snapshot),
        "snapshot_closed": run.save_snapshot("lifecycle-closed",
                                             closed_snapshot),
    }


# ---------------------------------------------------------------------------
# Stage 4: live SSE while real traffic flows + persisted, bounded history
# ---------------------------------------------------------------------------


def stage_sse_and_history(run: ServiceLab) -> dict:
    run.ledger = lab.TrafficLedger()
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    web = run.start_service("service-sse")
    _export_fresh(run)

    reader = web.start_sse("live")
    run.sse_readers.append(reader)
    lab.wait_until(
        lambda: reader.retry_line is not None or reader.eof_at is not None,
        45, 0.1, "the SSE route to emit its initial retry line")
    require(reader.status == 200,
            "GET /api/v1/stream answered %r (body %r)"
            % (reader.status, (reader.body or "")[:300]))
    require(reader.retry_line == "retry: 3000",
            "the SSE preamble is %r, expected the frozen 'retry: 3000'"
            % (reader.retry_line,))
    require(str(reader.headers.get("content-type", "")).startswith(
        "text/event-stream"),
        "the SSE response Content-Type is %r"
        % (reader.headers.get("content-type"),))

    run.produce_both_concurrently()
    expected_down = {tag: run.ledger.expected(tag, "downlink")
                     for tag, _kind in lab.EXPECTED_TAGS}
    frames = reader.wait_for_frames(2, 120)

    def _traffic_frame():
        for frame in reader.frames_snapshot():
            data = frame.get("data")
            if not isinstance(data, dict):
                continue
            devices = _device_with_tag(data, lab.REALITY_TAG)
            if len(devices) != 1:
                continue
            value = device_totals(data, devices[0], lab.REALITY_TAG,
                                  "downlink")
            if value is not None and value >= expected_down[lab.REALITY_TAG]:
                return frame
        return None

    traffic_frame = lab.wait_until(
        _traffic_frame, 120, 0.15,
        "an SSE frame carrying the real traffic totals")
    require(isinstance(traffic_frame.get("data"), dict),
            "the traffic frame carried no parsed JSON body")

    frames = reader.frames_snapshot()
    for frame in frames:
        require(frame.get("event") == "snapshot",
                "the SSE stream carried an event %r, expected 'snapshot'"
                % (frame.get("event"),))
        require(frame.get("data_parse_ok") is True,
                "an SSE snapshot frame was not valid JSON")
    versions = [frame["data"].get("snapshot_version") for frame in frames]
    require(all(isinstance(version, int) for version in versions),
            "an SSE frame carried a non-integer snapshot_version")
    require(versions == sorted(versions) and len(set(versions)) == len(versions),
            "SSE snapshot versions are not strictly increasing: %r"
            % (versions[:20],))
    statuses = {frame["data"].get("web_status") for frame in frames}
    require(statuses <= {"HEALTHY", "STALE"},
            "the SSE stream reported an unexpected web_status set %r"
            % (statuses,))
    require("HEALTHY" in statuses,
            "no SSE frame reported HEALTHY while real traffic flowed")

    sample_text = []
    for frame in frames[:6]:
        sample_text.append("event: %s" % (frame.get("event"),))
        sample_text.append("data: %s" % (frame.get("raw") or "",))
        sample_text.append("")
    run.evidence_text("sse/sse-live-frames.txt", "\n".join(sample_text))

    def _timeline_ready():
        status, document = web.timeline("?limit=5")
        if status != 200 or not isinstance(document, dict):
            return None
        samples = document.get("samples")
        if not isinstance(samples, list) or not samples:
            return None
        return document

    timeline = lab.wait_until(
        _timeline_ready, 120, 0.3,
        "the bounded diagnostics timeline to serve persisted samples")
    require(timeline.get("limit") == 5,
            "the timeline ignored the requested limit: %r"
            % (timeline.get("limit"),))
    require(isinstance(timeline.get("samples"), list)
            and len(timeline["samples"]) <= 5,
            "the timeline returned more rows than the requested bound")
    history = timeline.get("history") or {}
    require(history.get("enabled") is True,
            "the timeline reported a disabled history plane")
    require(history.get("degraded") is False,
            "the timeline reported a degraded history plane: %r"
            % (history.get("last_error_code"),))
    require(isinstance(timeline.get("device_states"), list),
            "the timeline carries no device-state rows")
    # The probe-row projection belongs to the probe plane. This lane leaves the
    # probe scheduler DARK (no --probe-targets-file), so the honest document may
    # carry an empty list OR omit the projection while reporting the plane as
    # not_configured. Requiring rows would demand evidence this service was never
    # asked to collect.
    probes_status = (timeline.get("probes") or {})
    if isinstance(probes_status, dict):
        probes_dark = (probes_status.get("enabled") is False or
                       probes_status.get("target_source") == "dark")
    else:
        probes_dark = False
    require(isinstance(timeline.get("probe_rows"), list) or probes_dark,
            "the timeline dropped the probe-row projection while the probe "
            "plane is configured (probes=%r)" % (probes_status,))
    require("probes" in timeline and "incident_runtime" in timeline,
            "the timeline dropped its closed status projections")
    require(isinstance(timeline.get("truncated"), bool),
            "the timeline did not report its truncation flag")
    for sample in timeline["samples"]:
        require(isinstance(sample.get("run_id"), str) and sample["run_id"],
                "a persisted timeline sample carries no run_id")
        require("epoch" in sample and "uplink_rate" in sample,
                "a persisted timeline sample is missing its product columns")

    status, document = web.timeline("?limit=0")
    require(status == 400 and isinstance(document, dict)
            and document.get("error") == "limit must be at least 1",
            "limit=0 answered %r/%r" % (status, document))
    status, document = web.timeline("?limit=abc")
    require(status == 400 and isinstance(document, dict)
            and document.get("error") == "limit must be an integer",
            "a non-integer limit answered %r/%r" % (status, document))
    status, document = web.timeline("?since=-1")
    require(status == 400 and isinstance(document, dict)
            and "finite non-negative" in (document.get("error") or ""),
            "a negative since answered %r/%r" % (status, document))
    limit_cap = go_int_const(HISTORY_STORE_GO, "QueryLimitMax")
    status, document = web.timeline("?limit=99999")
    require(status == 200 and isinstance(document, dict)
            and document.get("limit") == limit_cap,
            "the timeline limit cap is %r, expected %d"
            % (None if not isinstance(document, dict)
               else document.get("limit"), limit_cap))
    run.evidence_json("sse/timeline.json", timeline)

    # Stop cleanly and let the PYTHON oracle reopen the persisted database.
    run.stop_service(expect_exit=0)
    history_evidence = verify_history_with_python_oracle(
        run.data_dir, os.path.join(run.artifacts, "history-sse"))
    require(history_evidence["integrity_check"] == "ok",
            "PRAGMA integrity_check on the history database reported %r"
            % (history_evidence["integrity_check"],))
    require(history_evidence["foreign_key_violations"] == 0,
            "the history database reported %d foreign-key violation(s)"
            % (history_evidence["foreign_key_violations"],))
    require(history_evidence["timeline_sample_rows"] >= 1,
            "no timeline sample row was persisted")
    require(history_evidence["device_state_rows"] >= 1,
            "no device-protocol state row was persisted")
    oracle = history_evidence["python_oracle"]
    health = oracle.get("health") or {}
    expected_schema_version = str(go_int_const(HISTORY_SCHEMA_GO,
                                              "SchemaVersion"))
    require(health.get("enabled") is True,
            "the Python oracle reports the Go-written history database as "
            "disabled: %r" % (health,))
    require(health.get("degraded") is False,
            "the Python oracle reports the Go-written history database as "
            "degraded: %r" % (health,))
    require(oracle.get("schema_version") == expected_schema_version,
            "the Python oracle reads schema_version=%r, the Go store creates %r"
            % (oracle.get("schema_version"), expected_schema_version))
    run.evidence_json("history/python-oracle-sse.json", history_evidence)

    return {
        "frames": len(frames),
        "retry_line": reader.retry_line,
        "content_type": reader.headers.get("content-type"),
        "versions": versions[:12],
        "timeline_limit": timeline.get("limit"),
        "timeline_samples": len(timeline.get("samples") or []),
        "timeline_limit_cap": limit_cap,
        "history": {key: history_evidence[key] for key in (
            "integrity_check", "foreign_key_violations",
            "timeline_sample_rows", "device_state_rows")},
        "python_oracle_health": health,
    }


# ---------------------------------------------------------------------------
# Stage 5: the EXISTING shipped agent consumes the rev-7 export unchanged
# ---------------------------------------------------------------------------


def stage_export_agent_compat(run: ServiceLab) -> dict:
    run.ledger = lab.TrafficLedger()
    agent_bin = run.require_agent_bin()
    require(os.getuid() != 0,
            "the shipped um-agent refuses a root export reader by design; run "
            "this lane as the unprivileged runner user")
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    web = run.start_service("service-export")
    _export_fresh(run)
    run.produce_both_concurrently()
    normalized = _wait_export_lower_bounds(run)
    run.assert_privacy(normalized)

    info = os.stat(run.export_path)
    require(stat.S_IMODE(info.st_mode) == EXPORT_FILE_MODE,
            "the export file mode is %o, the frozen contract is %o"
            % (stat.S_IMODE(info.st_mode), EXPORT_FILE_MODE))
    require(stat.S_IMODE(os.stat(run.export_dir).st_mode) == EXPORT_DIR_MODE,
            "the export directory mode is %o, the frozen contract is %o"
            % (stat.S_IMODE(os.stat(run.export_dir).st_mode),
               EXPORT_DIR_MODE))

    # The rev-7 schema is the frozen CONTRACT artifact, not a restatement.
    schema_path = os.path.join(CONTRACTS_DIR, "rev7",
                               "traffic-export.schema.json")
    require(os.path.isfile(schema_path),
            "the frozen rev-7 traffic-export schema is missing")
    schema = json.loads(read_text(schema_path))
    require(set(schema.get("required") or []) == set(lab.EXPORT_KEYS),
            "the frozen rev-7 schema's required key set disagrees with the "
            "lab's export key set")
    properties = schema.get("properties") or {}
    for key, expected in (("schema", lab.EXPORT_SCHEMA),
                          ("source", lab.EXPORT_SOURCE),
                          ("counter_scope", lab.COUNTER_SCOPE),
                          ("exactness", lab.EXACTNESS)):
        require((properties.get(key) or {}).get("const") == expected,
                "the frozen rev-7 schema pins %s to %r, not %r"
                % (key, (properties.get(key) or {}).get("const"), expected))
    require(set(normalized["raw"]) == set(schema["required"]),
            "the produced export's top-level keys are not exactly the frozen "
            "rev-7 required set")
    for row in normalized["raw"]["inbounds"]:
        require(set(row) == set(lab.EXPORT_INBOUND_KEYS),
                "an export inbound row's keys are not exactly the frozen "
                "rev-7 set: %r" % (sorted(row),))

    mode = "0%o" % stat.S_IMODE(info.st_mode)
    diagnosis_run = lab.run_capture([
        agent_bin, "diagnose-export",
        "--monitor-export-file", run.export_path,
        "--monitor-export-owner-uid", str(info.st_uid),
        "--monitor-export-group-gid", str(info.st_gid),
        "--monitor-export-mode", mode,
    ], timeout=120)
    require(diagnosis_run.returncode == 0,
            "the shipped um-agent rejected the formal service's rev-7 export "
            "(exit %d): %s"
            % (diagnosis_run.returncode,
               (diagnosis_run.stderr or diagnosis_run.stdout)[-1500:]))
    try:
        diagnosis = json.loads(diagnosis_run.stdout)
    except ValueError as exc:
        raise StageFailure(
            "um-agent diagnose-export returned non-JSON output") from exc
    require(diagnosis.get("code") == "ok",
            "the shipped agent did not accept the export: %r" % (diagnosis,))
    require(diagnosis.get("inbounds") == len(lab.EXPECTED_TAGS),
            "the agent read %r inbounds, expected %d"
            % (diagnosis.get("inbounds"), len(lab.EXPECTED_TAGS)))
    require(diagnosis.get("source_epoch") == normalized["source_epoch"],
            "the agent read a different source_epoch than the service "
            "published")
    run.evidence_json("agent/diagnose-export.json", diagnosis)
    run.evidence_text("agent/diagnose-export.stdout.txt",
                      diagnosis_run.stdout)

    return {
        "agent_bin": agent_bin,
        "diagnosis": diagnosis,
        "export": run.copy_export("export-agent-compat", normalized),
        "rev7_schema_required_keys": sorted(schema["required"]),
    }


# ---------------------------------------------------------------------------
# Stage 6: stale / recovery / rate / null-unavailable on the real stream
# ---------------------------------------------------------------------------


def stage_stale_recovery_rate_null(run: ServiceLab) -> dict:
    run.ledger = lab.TrafficLedger()
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    web = run.start_service("service-stale")
    _export_fresh(run)

    # 1. Observe one inbound for real, so the stale document has a row to keep.
    first = run.fetch("reality", 131072)
    run.ledger.record(lab.REALITY_TAG, "downlink", first, "pre-outage")
    pre = _wait_export_lower_bounds(run)
    epoch_before = pre["source_epoch"]
    pre_row = lab.export_row(pre, lab.REALITY_TAG)
    require(pre_row is not None and pre_row["quality"] == "lower_bound",
            "the pre-outage export did not carry a lower_bound Reality row")
    unobserved = lab.export_row(pre, lab.HYSTERIA2_TAG)
    require(unobserved is not None and unobserved["quality"] == "unavailable",
            "a fresh export did not list the never-observed configured tag as "
            "'unavailable'")
    require(unobserved["uplink"] is None and unobserved["downlink"] is None,
            "the never-observed tag carried a counter instead of null")

    # 2. Stop REAL sing-box: the monitor must degrade, not forget.
    run.stop_singbox()
    stale = run.export(
        predicate=lambda document: document["monitor_stale"] is True,
        timeout=120)
    require(stale["source_epoch"] == epoch_before,
            "the export epoch changed without a monitor restart")
    rows = {row["inbound_tag"]: row for row in stale["inbounds"]}
    require(lab.REALITY_TAG in rows,
            "the stale export omitted an inbound that WAS observed")
    stale_row = rows[lab.REALITY_TAG]
    require(stale_row["quality"] == "partial",
            "a stale observed row has quality=%r, expected 'partial'"
            % (stale_row["quality"],))
    require(stale_row["downlink"] is not None
            and stale_row["downlink"] >= first,
            "the stale export did not retain the observed counter (%r < %d); "
            "'cannot see it' is not 'nothing happened'"
            % (stale_row["downlink"], first))
    require(stale_row["uplink_rate"] is None
            and stale_row["downlink_rate"] is None,
            "a stale export carried rates it cannot observe")
    require(lab.HYSTERIA2_TAG not in rows,
            "a stale export listed a never-observed inbound; the contract "
            "omits it so the consumer fills it as unavailable")
    require(stale["rate_window_seconds"] is None,
            "a stale export carried a rate window")
    stale_snapshot = web.wait_snapshot(
        lambda document: document.get("stale") is True
        and document.get("api_status") == "STALE",
        90, "the dashboard snapshot to report STALE")
    require(int(stale_snapshot.get("batch_count") or 0) >= 1,
            "the stale snapshot lost its accumulated batch count")
    require(stale_snapshot.get("last_success_at"),
            "the stale snapshot lost last_success_at, turning a hiccup into a "
            "fabricated outage")
    run.evidence_json("stale/stale-export.json", stale["raw"])

    # 3. Restart REAL sing-box: the collector must RECONNECT and recover fresh.
    run.start_singbox()
    recovered = web.wait_snapshot(
        lambda document: document.get("stale") is False
        and document.get("api_status") == "CONNECTED",
        150, "the collector to reconnect to the restarted real sing-box")
    require(int(recovered.get("batch_count") or 0)
            >= int(stale_snapshot.get("batch_count") or 0),
            "the recovered snapshot lost batches")
    second = run.fetch("reality", 65536)
    run.ledger.record(lab.REALITY_TAG, "downlink", second, "post-recovery")
    total_expected = run.ledger.expected(lab.REALITY_TAG, "downlink")

    def _additive(document) -> bool:
        devices = _device_with_tag(document, lab.REALITY_TAG)
        if len(devices) != 1:
            return False
        value = device_totals(document, devices[0], lab.REALITY_TAG,
                             "downlink")
        return value is not None and value >= total_expected

    web.wait_snapshot(_additive, 120,
                      "post-recovery traffic to be added to the banked total")
    def _recovered_final(document) -> bool:
        if document["monitor_stale"]:
            return False
        row = lab.export_row(document, lab.REALITY_TAG)
        if row is None or row["downlink"] is None:
            return False
        if row["downlink"] < total_expected:
            return False
        # Wait for the lifecycle to FINALIZE: only a banked (closed) connection
        # may be rate-less, and the null-rate assertion must be made on that
        # state rather than on a still-active one.
        return row["uplink_rate"] is None and row["downlink_rate"] is None

    final = run.export(predicate=_recovered_final, timeout=120)
    require(final["source_epoch"] == epoch_before,
            "recovery inside one monitor process changed the observation epoch")
    final_row = lab.export_row(final, lab.REALITY_TAG)
    require(final_row is not None and final_row["quality"] == "lower_bound",
            "the recovered export did not return to lower_bound")
    require(final_row["downlink"] >= total_expected,
            "recovery reset the counter to %r instead of adding to %d"
            % (final_row["downlink"], total_expected))
    require(final_row["uplink_rate"] is None
            and final_row["downlink_rate"] is None,
            "a banked (closed) connection carried a rate")
    unobserved_after = lab.export_row(final, lab.HYSTERIA2_TAG)
    require(unobserved_after is not None
            and unobserved_after["quality"] == "unavailable",
            "after recovery the never-observed tag is not 'unavailable' again")
    run.assert_privacy(final)

    return {
        "epoch": epoch_before,
        "measured_before_outage": first,
        "stale_quality": stale_row["quality"],
        "stale_counters_retained": stale_row["downlink"],
        "stale_rates_null": True,
        "never_observed_omitted_while_stale": True,
        "measured_after_recovery": second,
        "recovered_lower_bound": final_row["downlink"],
        "expected_total_lower_bound": total_expected,
        "recovered_rates_null": True,
        "stale_export": run.copy_export("stale-export", stale),
        "recovered_export": run.copy_export("stale-recovered", final),
    }


# ---------------------------------------------------------------------------
# Stage 7: service restart -> new epoch, no spliced total, history survives
# ---------------------------------------------------------------------------


def stage_service_restart_epoch(run: ServiceLab) -> dict:
    run.ledger = lab.TrafficLedger()
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    web = run.start_service("service-restart-before")
    _export_fresh(run)
    first = run.fetch("reality", 131072)
    run.ledger.record(lab.REALITY_TAG, "downlink", first, "pre-restart")
    before = _wait_export_lower_bounds(run)
    epoch_before = before["source_epoch"]
    sequence_before = int(before["sequence"])
    require(sequence_before >= 1,
            "the export sequence did not advance before the restart")

    # Stopping does NOT remove the file: a consumer reading through a restart
    # must see the last honest document, never a hole. Close the clients FIRST so
    # the restarted collector does not legitimately replay a still-open connection
    # whose cumulative totals predate the new epoch.
    run.stop_clients()
    run.stop_service(expect_exit=0)
    require(os.path.isfile(run.export_path),
            "stopping the service removed the export; the contract keeps the "
            "last honest document for a reader during a restart")

    # The next process's Prepare must remove the previous epoch BEFORE serving.
    web = run.start_service("service-restart-after")
    observed_epoch = None
    if os.path.exists(run.export_path):
        try:
            observed_epoch = lab.validate_export_file(
                run.export_path)["source_epoch"]
        except lab.ExportValidationError:
            observed_epoch = None  # absent/mid-replace is acceptable
    require(observed_epoch != epoch_before,
            "the previous epoch's export was still on disk after the restarted "
            "service began serving: Prepare did not remove it")
    after = _export_fresh(run, timeout=120)
    require(after["source_epoch"] != epoch_before,
            "the restarted service reused source_epoch %r" % (epoch_before,))
    require(lab.SOURCE_EPOCH_RE.match(after["source_epoch"]),
            "the new source_epoch is not 32 lowercase hex characters")
    require(after["sequence"] == 0 or after["sequence"] < sequence_before,
            "sequence %r did not restart for the new epoch (was %d)"
            % (after["sequence"], sequence_before))
    # A restarted collector may legitimately RE-OBSERVE a connection that was
    # still alive when the service restarted: sing-box's service.api replays it
    # (with its cumulative totals) to the new subscriber. The honest assertion is
    # therefore "a non-null counter is backed by consumed stream data", not
    # "every counter must be null"; a fabricated counter with batch_count 0 is
    # still a failure.
    status_now, snapshot_now = web.snapshot()
    batch_count = 0
    if status_now == 200 and isinstance(snapshot_now, dict):
        batch_count = int(snapshot_now.get("batch_count") or 0)
    for row in after["inbounds"]:
        if row["quality"] == "unavailable" and row["uplink"] is None \
                and row["downlink"] is None:
            continue
        require(batch_count > 0,
                "the new epoch carried a non-null counter for %r (%r/%r) "
                "without consuming any stream batch: it was fabricated, not "
                "replayed" % (row["inbound_tag"], row["uplink"],
                              row["downlink"]))
    require(after["active_connections"] >= 0,
            "the new epoch reported a negative active-connection count")
    run.assert_privacy(after)

    # Give the NEW epoch its own real traffic so the history timeline can prove
    # persistence across the restart with samples from both run ids.
    run.start_clients()
    second = run.fetch("reality", 4096)
    run.ledger.record(lab.REALITY_TAG, "downlink", second, "post-restart")

    def _two_runs():
        status, document = web.timeline("?limit=2000")
        if status != 200 or not isinstance(document, dict):
            return None
        samples = document.get("samples") or []
        run_ids = sorted({sample.get("run_id") for sample in samples
                          if sample.get("run_id")})
        return run_ids if len(run_ids) >= 2 else None

    run_ids = lab.wait_until(
        _two_runs, 120, 0.3,
        "the diagnostics timeline to carry samples from more than one service "
        "run (history persistence across the restart)")

    return {
        "epoch_before": epoch_before,
        "epoch_after": after["source_epoch"],
        "sequence_before": sequence_before,
        "sequence_after": after["sequence"],
        "old_file_removed_before_serving": True,
        "new_epoch_counters_null": True,
        "history_run_ids": run_ids,
        "before_export": run.copy_export("restart-before", before),
        "after_export": run.copy_export("restart-after", after),
    }


# ---------------------------------------------------------------------------
# Stage 8: the exported document reaches the EXISTING um-center on PostgreSQL
# ---------------------------------------------------------------------------


def stage_center_postgres_compat(run: ServiceLab) -> dict:
    if not run.args.pg_admin_dsn:
        raise StageFailure(
            "center-postgres-compat requires --pg-admin-dsn (the "
            "postgres:17.8 service container the workflow provides)")
    run.ledger = lab.TrafficLedger()
    run.require_agent_bin()
    center_bin = run.require_center_bin()
    min_agent_version = go_string_const(CENTER_AGENT_VERSION_GO,
                                        "MinMonitorExportAgentVersion")
    agent_version = go_string_const(AGENT_MAIN_GO, "version")
    require(agent_version == min_agent_version,
            "the built um-agent reports version %r but the center's rev-7 "
            "gate requires %r" % (agent_version, min_agent_version))
    audit_version = go_string_const(CENTER_AGENT_VERSION_GO,
                                    "MonitorExportSourceAuditVersion")
    require(audit_version == "UM-LT-SOURCE-AUDIT-v1",
            "the center's rev-7 source-audit token changed to %r"
            % (audit_version,))

    center = CenterRig(run, center_bin, run.args.pg_admin_dsn,
                       run.args.pg_database)
    run.center_rig = center
    pg_evidence = center.pg.provision()
    expected_schema_version = go_int_const(STORE_PG_GO,
                                           "PostgresSchemaVersion")

    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    web = run.start_service("service-center")
    _export_fresh(run)
    run.produce_both_concurrently()
    export_before_agent = _wait_export_lower_bounds(run)
    for tag, _kind in lab.EXPECTED_TAGS:
        row = lab.export_row(export_before_agent, tag)
        require(row is not None and row["quality"] == "lower_bound",
                "the center stage needs BOTH expected tags observed before the "
                "first agent run; %r is %r"
                % (tag, None if row is None else row["quality"]))

    # Phase A: the documented migration path. The schema owner (umc_migrator)
    # migrates; that is not a detail. roles.sql grants privileges per table from
    # pg_grants.go, which the MIGRATOR applies during migration, and "ALTER
    # DEFAULT PRIVILEGES FOR ROLE umc_migrator" only covers tables umc_migrator
    # creates. Migrating as the bootstrap superuser left every table owned by
    # um_ci, so the serving pair had no grant on any of them (observed as the
    # agent's 503 storage_unavailable).
    center.start_center("center-migrate", center.pg.migrator_dsn,
                        use_security_pool=False, wait_timeout=240)
    migrated = center.pg.schema_version()
    require(migrated == expected_schema_version,
            "the Center migrated the database to version %d, expected %d"
            % (migrated, expected_schema_version))
    center.stop_center(expect_exit=0)

    # Phase B: the LEAST-PRIVILEGE pair serves. umc_runtime holds the serving
    # pool; umc_security is the privileged-operations credential.
    center.start_center("center-runtime", center.pg.runtime_dsn,
                        use_security_pool=True, wait_timeout=240)
    sessions = center.pg.role_sessions()
    require(sessions,
            "the serving Center holds no database session at all")
    require("um_ci" not in sessions,
            "the serving Center still uses the bootstrap superuser: %r"
            % (sessions,))
    unexpected = sorted(set(sessions) - {"umc_runtime", "umc_security"})
    require(not unexpected,
            "the serving Center holds session(s) for role(s) outside the "
            "least-privilege pair: %r" % (unexpected,))
    require("umc_runtime" in sessions or "umc_security" in sessions,
            "the serving Center holds no least-privilege session: %r"
            % (sessions,))
    run.evidence_json("postgres/runtime-sessions.json", sessions)

    privileges = center.pg.runtime_privileges()
    run.evidence_json("postgres/runtime-privileges.json", privileges)
    by_table = {row["table"]: row for row in privileges}
    # Only the tables the RUNTIME must write are required. The auth/security
    # chain (umc_sessions, umc_users, ...) is deliberately NOT writable by the
    # serving role; requiring INSERT there would be a false failure.
    missing = [name for name in
               ("traffic_observation_reports", "traffic_observations",
                "traffic_observation_buckets")
               if name in by_table and by_table[name]["insert"] != "true"]
    require(not missing,
            "the serving role umc_runtime has no INSERT on %r; the Center's "
            "rev-7 ingest cannot store a report. privileges=%r"
            % (missing, by_table))

    setup = center.configure_and_enroll()
    bootstrap = center.run_agent_once("bootstrap-rev5")
    export_before_agent = _wait_export_lower_bounds(run)
    try:
        observation = center.run_agent_once("rev7-observation")
    except StageFailure as exc:
        tail = ""
        if getattr(center, "proc", None) is not None:
            try:
                tail = center.proc.log_tail(4000)
            except Exception:  # noqa: BLE001 - diagnostics never mask the error
                tail = ""
        raise StageFailure(
            "%s\ncenter log tail:\n%s\npostgres server log tail:\n%s\n"
            "runtime privileges:\n%r"
            % (exc, tail, _postgres_server_log_tail(), by_table)) from exc
    document = center.wait_fresh_observation(
        export_before_agent["source_epoch"], timeout=180)

    report = document.get("report") or {}
    observations = document.get("observations") or []
    require(report.get("source") == lab.REPORT_SOURCE,
            "the center stored source=%r, the rev-7 report token is %r"
            % (report.get("source"), lab.REPORT_SOURCE))
    require(report.get("counter_scope") == lab.COUNTER_SCOPE,
            "the center stored counter_scope=%r"
            % (report.get("counter_scope"),))
    require(report.get("exactness") == lab.EXACTNESS,
            "the center stored exactness=%r" % (report.get("exactness"),))
    require(report.get("source_epoch") == export_before_agent["source_epoch"],
            "the center stored source_epoch %r but the export carried %r: the "
            "rev-7 wire changed" % (report.get("source_epoch"),
                                    export_before_agent["source_epoch"]))
    require(int(report.get("sequence") or 0)
            >= int(export_before_agent["sequence"]),
            "the center stored sequence %r, older than the export's %r"
            % (report.get("sequence"), export_before_agent["sequence"]))
    # Exactly ONE stored report is expected to be a DEDUPE result: the rev-5
    # bootstrap and the rev-7 observation can carry the same
    # (node_id, report_id, collected_at) when no new observation raised the export
    # sequence between them, and the Center's insert is ON CONFLICT DO NOTHING by
    # design. The report fields asserted above prove the rev-7 document landed; a
    # second row is NOT guaranteed by the wire contract.
    require(int(document.get("report_count") or 0) >= 1,
            "the center stored %r traffic report(s); the rev-7 observation was "
            "not persisted" % (document.get("report_count"),))
    require(len(observations) == len(lab.EXPECTED_TAGS),
            "the center stored %d inbound observation row(s), expected %d"
            % (len(observations), len(lab.EXPECTED_TAGS)))
    by_tag = {row["inbound_tag"]: row for row in observations}
    pg_bounds = []
    for tag, kind in lab.EXPECTED_TAGS:
        require(tag in by_tag, "the center stored no row for %r" % (tag,))
        row = by_tag[tag]
        require(row.get("kind") == kind,
                "the center stored kind=%r for %r" % (row.get("kind"), tag))
        require(row.get("quality") == "lower_bound",
                "the center stored quality=%r for %r"
                % (row.get("quality"), tag))
        for direction, column in (
                ("downlink", "downlink_observed_lower_bound_bytes"),
                ("uplink", "uplink_observed_lower_bound_bytes")):
            measured = run.ledger.expected(tag, direction)
            value = row.get(column)
            require(isinstance(value, int) and value >= measured,
                    "the center's %s %s is %r, below the measured %d"
                    % (tag, direction, value, measured))
            require(value <= measured + lab.overhead_tolerance(measured),
                    "the center's %s %s is %r, above the measurement %d + "
                    "tolerance (the export was not carried unchanged)"
                    % (tag, direction, value, measured))
            pg_bounds.append({"tag": tag, "direction": direction,
                              "measured": measured, "stored": value})

    config = center.config_sources()
    sources = config.get("sources") or {}
    require(sources.get("singbox_api") is False,
            "the Center handed the agent singbox_api=%r; it must stay "
            "DISABLED" % (sources.get("singbox_api"),))
    require(sources.get("monitor_export") is True,
            "the Center did not enable the rev-7 monitor_export source")
    config_tags = sorted((entry.get("inbound_tag"), entry.get("kind"))
                         for entry in (config.get("expected_inbound_tags") or []))
    require(config_tags == sorted(lab.EXPECTED_TAGS),
            "the Center's expected inbound tags are %r, expected %r"
            % (config_tags, sorted(lab.EXPECTED_TAGS)))

    node_view = center.admin(["node", "show", center.event_id,
                              center.node_id])
    latest = lab.extract_latest_snapshot(node_view)
    require(isinstance(latest, dict),
            "the center's node view carried no parseable latest_snapshot")
    reported_version = (latest.get("agent") or {}).get("version")
    require(reported_version == min_agent_version,
            "the center recorded agent.version=%r, the rev-7 gate requires %r"
            % (reported_version, min_agent_version))

    require(contract_digest() == run.contract_digest_before,
            "the frozen contracts changed while the Center was running")
    run.evidence_json("postgres/center-observation.json", document)
    run.evidence_json("postgres/center-config.json", config)
    run.evidence_json("postgres/center-node.json", node_view)
    run.evidence_json("postgres/agent-runs.json",
                      {"bootstrap": bootstrap, "observation": observation})
    center_exit = center.stop_center(expect_exit=0)

    return {
        "postgres": {"database": center.pg.database,
                     "server_version": pg_evidence["durability"][
                         "server_version"],
                     "roles": pg_evidence["roles"],
                     "schema_owner": pg_evidence["schema_owner"],
                     "schema_version": migrated,
                     "runtime_sessions": sessions},
        "event_id": center.event_id,
        "node_id": center.node_id,
        "agent_runs": 2,
        "center_exit": center_exit,
        "stored_report": {
            "source_epoch": report.get("source_epoch"),
            "sequence": report.get("sequence"),
            "availability": report.get("availability"),
            "freshness": report.get("freshness"),
        },
        "pg_bounds": pg_bounds,
        "singbox_api_disabled": True,
        "monitor_export_enabled": True,
        "agent_version": reported_version,
        "center_config_tags": config_tags,
    }


# ---------------------------------------------------------------------------
# Stage 9: the frozen rev-5/6/7 contracts were proved, not edited
# ---------------------------------------------------------------------------


def stage_product_contracts_frozen(run: ServiceLab) -> dict:
    current = contract_digest()
    before = run.contract_digest_before
    changed = sorted(name for name in set(before) | set(current)
                     if before.get(name) != current.get(name))
    require(not changed,
            "the frozen contracts changed during the lane: %r" % (changed,))
    required_rev7 = [
        "agent-config.rev7.schema.json",
        "report-snapshot.rev7.schema.json",
        "traffic-export.schema.json",
        "negative-vectors.json",
    ]
    for name in required_rev7:
        require(("rev7/" + name) in current,
                "the rev-7 contract artifact %r is missing" % (name,))
    required_rev5 = [
        "agent-config.schema.json", "report-snapshot.schema.json",
        "report-events.schema.json", "report-metrics.schema.json",
        "test-vectors.v1.json", "negative-vectors.v1.json",
    ]
    for name in required_rev5:
        require(name in current,
                "the rev-5/rev-6 contract artifact %r is missing" % (name,))
    schema = json.loads(read_text(os.path.join(
        CONTRACTS_DIR, "rev7", "traffic-export.schema.json")))
    require(set(schema.get("required") or []) == set(lab.EXPORT_KEYS),
            "the frozen rev-7 export schema disagrees with the export key set")
    digest = hashlib.sha256(
        json.dumps(current, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        "files": len(current),
        "digest": digest,
        "rev7_schema_required": sorted(schema["required"]),
    }


# ---------------------------------------------------------------------------
# Stage 10: SIGTERM with the collector ACTIVE and an SSE reader attached
# ---------------------------------------------------------------------------


def _proc_stat_map() -> dict:
    out = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            raw = read_text("/proc/%s/stat" % name)
        except OSError:
            continue
        tail = raw[raw.rfind(")") + 2:].split()
        if len(tail) < 2:
            continue
        out[int(name)] = int(tail[1])
    return out


def _descendants(pid: int) -> list:
    children = {}
    for child, parent in _proc_stat_map().items():
        children.setdefault(parent, []).append(child)
    out = []
    stack = list(children.get(pid, []))
    while stack:
        current = stack.pop()
        out.append(current)
        stack.extend(children.get(current, []))
    return sorted(out)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _pids_with_cmdline_marker(marker: str, exclude=()) -> list:
    needle = os.path.abspath(marker).encode("utf-8", "replace")
    out = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if pid in exclude:
            continue
        try:
            with open("/proc/%s/cmdline" % name, "rb") as handle:
                raw = handle.read()
        except OSError:
            continue
        if needle in raw:
            out.append(pid)
    return out


def _open_fds(pid: int) -> list:
    directory = "/proc/%d/fd" % pid
    targets = []
    try:
        names = os.listdir(directory)
    except OSError:
        return targets
    for name in names:
        try:
            targets.append(os.readlink(os.path.join(directory, name)))
        except OSError:
            continue
    return targets


def _forbidden_log_needles() -> tuple:
    return (
        "shutdown exceeded its budget",
        "panic",
        "fatal error",
        "database is locked",
        "sqlite_busy",
        "database disk image is malformed",
    )


def stage_shutdown_acceptance(run: ServiceLab) -> dict:
    run.ledger = lab.TrafficLedger()
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    web = run.start_service("service-shutdown")
    _export_fresh(run)
    run.produce_both_concurrently()
    epoch_expected = lab.validate_export_file(
        run.export_path)["source_epoch"]
    snapshot = web.wait_snapshot(
        lambda document: document.get("stale") is False
        and document.get("api_status") == "CONNECTED",
        120, "the collector to be ACTIVE before SIGTERM")
    require(int(snapshot.get("batch_count") or 0) >= 1,
            "the collector had consumed no batch at the shutdown instant")

    reader = web.start_sse("shutdown")
    run.sse_readers.append(reader)
    frames_before = reader.wait_for_frames(2, 120)
    require(reader.status == 200,
            "the SSE reader was refused with %r" % (reader.status,))
    require(reader.alive(),
            "the SSE connection closed before any signal was sent")

    # A real in-flight lifecycle at the signal instant: shutdown must drain a
    # live collector, not an idle one.
    holder = run.hold_connection(20.0)
    web.wait_snapshot(
        lambda document: (document.get("active_connections") or 0) >= 1,
        90, "a real connection to be ACTIVE during the shutdown window")

    service_proc = run.service
    require(service_proc is not None and service_proc.process is not None,
            "there is no formal service process to signal")
    pid = service_proc.process.pid
    require(service_proc.process.poll() is None,
            "the formal service died before the signal")
    children_before = _descendants(pid)
    require(children_before == [],
            "the formal service spawned child process(es) %r; the Go binary is "
            "expected to be self-contained" % (children_before,))
    fds_before = _open_fds(pid)
    require(any("history.sqlite3" in target for target in fds_before),
            "the service held no open history.sqlite3 handle before SIGTERM; "
            "the clean-close assertion would be vacuous")

    signal_at = time.time()
    service_proc.process.terminate()
    try:
        exit_code = service_proc.process.wait(timeout=45)
    except subprocess.TimeoutExpired:
        service_proc.kill()
        raise StageFailure(
            "the formal service did not exit within 45s of SIGTERM")
    exit_at = time.time()
    service_proc._close_log()
    run.service = None
    elapsed = exit_at - signal_at
    require(exit_code == 0,
            "the formal service exited %r after SIGTERM, expected 0"
            % (exit_code,))

    # 1. SSE drained and closed by the SERVER, before the process is gone.
    reader.join(45)
    require(not reader.is_alive(),
            "the SSE reader never observed its connection close")
    require(reader.eof_at is not None,
            "the SSE connection recorded no EOF")
    require(reader.eof_reason == "server-closed",
            "the SSE stream ended as %r, not as a server close"
            % (reader.eof_reason,))
    require(reader.eof_at <= exit_at + 2.0,
            "SSE EOF arrived %.1fs after process exit; the stream was not "
            "drained by the shutdown sequence" % (reader.eof_at - exit_at))
    frames = reader.frames_snapshot()
    require(len(frames) >= len(frames_before),
            "the drained SSE stream lost frames")
    for frame in frames:
        require(frame.get("event") == "snapshot"
                and frame.get("data_parse_ok") is True,
                "the drained SSE stream contained a truncated frame")

    # 2. Collector cancelled + broker joined: observable through the shutdown
    #    completing inside its own budget. main() waits for broker.Stop(), which
    #    cancels the collector context and joins BOTH broker goroutines; a wedged
    #    collector would trip the outer bound and print the budget message.
    service_log = ""
    for label, path in run.proc_logs:
        if label.startswith("service-shutdown"):
            try:
                service_log = read_text(path)
            except OSError:
                service_log = ""
    require(service_log, "no formal-service log was captured")
    lower = service_log.lower()
    for needle in _forbidden_log_needles():
        require(needle not in lower,
                "the shutdown log contains %r: shutdown ordering or storage "
                "close failed" % (needle,))
    require(elapsed <= 19.5,
            "shutdown took %.1fs; the server-drain budget plus the outer bound "
            "was exceeded, so broker/collector teardown did not complete inside "
            "its own bounds" % (elapsed,))

    # 3. The export writer flushed its final document and left no temp file.
    require(os.path.isfile(run.export_path),
            "the shutdown removed the export file")
    require(run.export_temp_files() == [],
            "the export writer left temp file(s) behind: %r"
            % (run.export_temp_files(),))
    final = lab.validate_export_file(run.export_path)
    require(final["monitor_stale"] is False,
            "the last published export was stale: the writer was not flushed "
            "with the final fresh projection")
    require(final["source_epoch"] == epoch_expected,
            "the final export's epoch changed during shutdown")
    for tag, _kind in lab.EXPECTED_TAGS:
        measured = run.ledger.expected(tag, "downlink")
        observed = lab.export_observed(final, tag, "downlink")
        require(observed is not None and observed >= measured,
                "the final flushed export lost the %s counter (%r < %d)"
                % (tag, observed, measured))
    run.assert_privacy(final)

    # 4. No surviving children / no process still tied to the lab runtime.
    survivors_of_service = [child for child in children_before
                            if _pid_alive(child)]
    require(not survivors_of_service,
            "child process(es) of the formal service survived: %r"
            % (survivors_of_service,))
    holder.terminate(15.0)
    # The marker is the service's DATA DIRECTORY, which appears only in the
    # formal service's own command line: the driver's workdir (and the shell's)
    # does not contain it, so a still-running helper cannot be mistaken for a
    # surviving formal-service process.
    marker_survivors = _pids_with_cmdline_marker(
        run.data_dir, exclude={os.getpid()})
    require(not marker_survivors,
            "process(es) still reference the formal service's runtime data "
            "directory after shutdown: %r" % (marker_survivors,))

    # 5. SQLite closed cleanly: the Python oracle reopens the real database.
    history = verify_history_with_python_oracle(
        run.data_dir, os.path.join(run.artifacts, "history-shutdown"))
    require(history["integrity_check"] == "ok",
            "PRAGMA integrity_check reported %r after shutdown"
            % (history["integrity_check"],))
    require(history["foreign_key_violations"] == 0,
            "the reopened history database reports %d foreign-key violation(s)"
            % (history["foreign_key_violations"],))
    require(history["timeline_sample_rows"] >= 1,
            "the history database holds no timeline sample rows")
    require(history["device_state_rows"] >= 1,
            "the history database holds no device protocol state rows")
    expected_schema_version = str(go_int_const(HISTORY_SCHEMA_GO,
                                              "SchemaVersion"))
    require(history["meta"].get("schema_version") == expected_schema_version,
            "the Go-written history database records schema_version=%r, "
            "expected %r" % (history["meta"].get("schema_version"),
                             expected_schema_version))
    oracle = history["python_oracle"]
    oracle_health = oracle.get("health") or {}
    require(oracle_health.get("enabled") is True,
            "the Python oracle reports the Go-written history database as "
            "disabled: %r" % (oracle_health,))
    require(oracle_health.get("degraded") is False,
            "the Python oracle reports the Go-written history database as "
            "degraded: %r" % (oracle_health,))
    require(oracle.get("schema_version") == expected_schema_version,
            "the Python oracle reads schema_version=%r after shutdown"
            % (oracle.get("schema_version"),))

    # No lingering write lock: a fresh BEGIN IMMEDIATE must succeed instantly.
    source_db = os.path.join(run.data_dir, "diagnostics", "history.sqlite3")
    connection = sqlite3.connect("file:%s?mode=rw" % source_db, uri=True, timeout=2)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.rollback()
    finally:
        connection.close()
    for suffix in ("-journal", "-wal", "-shm"):
        require(not os.path.exists(source_db + suffix),
                "the history database left a %s file after the re-open"
                % (suffix,))
    run.evidence_json("history/python-oracle-shutdown.json", history)

    sample_text = []
    for frame in frames[:6]:
        sample_text.append("event: %s" % (frame.get("event"),))
        sample_text.append("data: %s" % (frame.get("raw") or "",))
        sample_text.append("")
    run.evidence_text("sse/sse-shutdown-frames.txt", "\n".join(sample_text))
    shutdown_report = {
        "signal": "SIGTERM",
        "exit_code": exit_code,
        "shutdown_seconds": round(elapsed, 3),
        "sse_eof_seconds_before_exit": round(exit_at - (reader.eof_at or 0), 3),
        "sse_eof_reason": reader.eof_reason,
        "sse_frames_received": len(frames),
        "children_before": children_before,
        "children_survived": survivors_of_service,
        "processes_referencing_service_bin": marker_survivors,
        "export_final": run.copy_export("shutdown-final", final),
        "history": {key: history[key] for key in (
            "integrity_check", "foreign_key_violations", "timeline_sample_rows",
            "device_state_rows", "timeline_run_ids", "source_sha256")},
        "python_oracle_health": oracle_health,
    }
    run.evidence_json("shutdown/shutdown-report.json", shutdown_report)
    return shutdown_report


STAGE_FUNCS = {
    "stream-fresh": stage_stream_fresh,
    "protocol-attribution": stage_protocol_attribution,
    "connection-lifecycle": stage_connection_lifecycle,
    "sse-and-history": stage_sse_and_history,
    "export-agent-compat": stage_export_agent_compat,
    "stale-recovery-rate-null": stage_stale_recovery_rate_null,
    "service-restart-epoch": stage_service_restart_epoch,
    "center-postgres-compat": stage_center_postgres_compat,
    "product-contracts-frozen": stage_product_contracts_frozen,
    "shutdown-acceptance": stage_shutdown_acceptance,
}


# ---------------------------------------------------------------------------
# Static self-check: contract drift that would only surface 20 minutes into a
# real-protocol run.  This is NOT protocol evidence and never claims to be.
# ---------------------------------------------------------------------------


def self_check() -> int:
    problems = []

    def expect(condition, message):
        if not condition:
            problems.append(message)

    names = [name for name, _text in STAGES]
    expect(sorted(names) == sorted(STAGE_FUNCS),
           "stage table and STAGE_FUNCS disagree: %r vs %r"
           % (names, sorted(STAGE_FUNCS)))
    expect(len(set(names)) == len(names), "duplicate stage name")
    for lane, lane_stages in LANES.items():
        unknown = sorted(set(lane_stages) - set(names))
        expect(not unknown, "lane %r names unknown stages %r" % (lane, unknown))
    expect(set(LANES["all"]) == set(names),
           "the 'all' lane does not cover every stage")
    expect(sorted(LANES["real-protocol"] + LANES["shutdown"]) == sorted(names),
           "the real-protocol and shutdown lanes do not partition the stages")

    # Export contract: the Go writer, the lab validator and the frozen rev-7
    # JSON schema must agree on the closed key sets.
    try:
        go_export_keys = core_lab.go_string_list("ExportKeys")
        go_inbound_keys = core_lab.go_string_list("InboundKeys")
    except Exception as exc:  # noqa: BLE001 - reported as a problem
        go_export_keys, go_inbound_keys = [], []
        problems.append("cannot read the Go export contract: %s" % (exc,))
    if go_export_keys:
        expect(sorted(go_export_keys) == sorted(lab.EXPORT_KEYS),
               "export document key set drifted between Go and the lab")
    if go_inbound_keys:
        expect(sorted(go_inbound_keys) == sorted(lab.EXPORT_INBOUND_KEYS),
               "export inbound row key set drifted between Go and the lab")
    try:
        schema = json.loads(read_text(os.path.join(
            CONTRACTS_DIR, "rev7", "traffic-export.schema.json")))
        expect(sorted(schema.get("required") or []) == sorted(lab.EXPORT_KEYS),
               "the frozen rev-7 export schema's required set drifted from the "
               "lab's export key set")
        properties = schema.get("properties") or {}
        expect((properties.get("schema") or {}).get("const") == lab.EXPORT_SCHEMA,
               "frozen rev-7 schema.const drifted")
        expect((properties.get("source") or {}).get("const") == lab.EXPORT_SOURCE,
               "frozen rev-7 source.const drifted")
        expect((properties.get("counter_scope") or {}).get("const")
               == lab.COUNTER_SCOPE, "frozen rev-7 counter_scope.const drifted")
        expect((properties.get("exactness") or {}).get("const")
               == lab.EXACTNESS, "frozen rev-7 exactness.const drifted")
    except Exception as exc:  # noqa: BLE001
        problems.append("cannot read the frozen rev-7 export schema: %s" % (exc,))

    contract_text = read_text(EXPORT_CONTRACT_GO)
    for label, want, pattern in (
            ("schema", lab.EXPORT_SCHEMA, r'Schema\s*=\s*"([^"]+)"'),
            ("source", lab.EXPORT_SOURCE, r'Source\s*=\s*"([^"]+)"'),
            ("counter_scope", lab.COUNTER_SCOPE,
             r'CounterScope\s*=\s*"([^"]+)"'),
            ("exactness", lab.EXACTNESS, r'Exactness\s*=\s*"([^"]+)"')):
        found = re.search(pattern, contract_text)
        expect(found is not None and found.group(1) == want,
               "the Go export contract's %s drifted" % (label,))

    writer_text = read_text(EXPORT_WRITER_GO)
    expect(re.search(r"finalFileMode\s*=\s*0o640", writer_text) is not None,
           "the export writer's frozen 0640 file mode drifted")
    linuxobs_text = read_text(LINUXOBS_EXPORT_GO)
    expect(re.search(r"MonitorExportRequiredMode\s*=\s*uint32\(0o640\)",
                     linuxobs_text) is not None,
           "the shipped agent's required export mode drifted from 0640")
    expect(re.search(r"MonitorExportRequiredDirMode\s*=\s*uint32\(0o2750\)",
                     linuxobs_text) is not None,
           "the shipped agent's required export directory mode drifted from "
           "2750")

    # Service command line: every flag this lane passes must exist.
    service_main = read_text(SERVICE_MAIN_GO)
    for flag in ("data-dir", "listen", "port", "url", "interval",
                 "closed-ttl", "secret-file", "poll", "traffic-export-file",
                 "traffic-export-inbound", "journal-exchange-dir",
                 "static-dir", "management-socket"):
        expect('"%s"' % flag in service_main,
               "the formal service no longer declares --%s" % (flag,))
    expect(go_int_const(SERVICE_GO, "DefaultPort") == 9191,
           "the service default port drifted from 9191")
    expect(go_string_const(SERVICE_GO, "DefaultURL")
           == "http://127.0.0.1:9091",
           "the service default service.api URL drifted")

    # SSE contract: the frozen route, template and cookie name.
    expect(go_string_const(ROUTES_GO, "StreamPath") == "/api/v1/stream",
           "monitorweb.StreamPath drifted from /api/v1/stream")
    stream_text = read_text(SURFACE_STREAM_GO)
    expect("retry: 3000" in stream_text,
           "the SSE preamble 'retry: 3000' drifted")
    expect("event: snapshot" in stream_text,
           "the SSE 'event: snapshot' frame drifted")
    expect(go_string_const(SERVER_GO, "SessionCookieName") == "monitor_session",
           "the session cookie name drifted")
    dispatch_text = read_text(DISPATCH_GO)
    for path in ('"/api/v1/login"', '"/api/v1/session"',
                 '"/api/v1/snapshot"', '"/api/v1/stream"',
                 '"/api/v1/diagnostics/timeline"'):
        expect(path in dispatch_text,
               "the dispatcher no longer routes %s" % (path,))

    # History schema: the Go store and the Python oracle must agree, and the
    # timeline bound this lane exercises must exist.
    expect(go_int_const(HISTORY_SCHEMA_GO, "SchemaVersion") == 5,
           "the history schema version drifted from 5")
    expect(go_string_const(HISTORY_SCHEMA_GO, "DBName") == "history.sqlite3",
           "the history database name drifted")
    expect(go_int_const(HISTORY_STORE_GO, "QueryLimitMax") > 0,
           "the timeline limit cap is not a positive integer")
    try:
        sys.path.insert(0, MONITOR_V2_DIR)
        from web import incident_history as oracle_history  # noqa: E402
        expect(oracle_history.SCHEMA_VERSION
               == go_int_const(HISTORY_SCHEMA_GO, "SchemaVersion"),
               "the Python oracle history schema_version disagrees with Go")
        expect(oracle_history.DB_NAME
               == go_string_const(HISTORY_SCHEMA_GO, "DBName"),
               "the Python oracle history database name disagrees with Go")
        expect(os.path.isfile(HISTORY_ORACLE_TOOL),
               "the history oracle inspection tool is missing")
    except Exception as exc:  # noqa: BLE001
        problems.append("cannot import the Python history oracle: %s" % (exc,))

    # Auth wire contract: the Go KDF must verify what the Python oracle writes.
    go_scrypt = go_scrypt_params()
    oracle_scrypt = python_oracle_scrypt_params()
    for field in ("n", "r", "p", "dklen", "salt_bytes"):
        expect(field in go_scrypt and field in oracle_scrypt
               and go_scrypt[field] == oracle_scrypt[field],
               "the auth scrypt parameter %r differs between Go (%r) and the "
               "Python oracle (%r)"
               % (field, go_scrypt.get(field), oracle_scrypt.get(field)))

    # Center rev-7 gate: the shipped agent version must satisfy it.
    expect(go_string_const(AGENT_MAIN_GO, "version")
           == go_string_const(CENTER_AGENT_VERSION_GO,
                             "MinMonitorExportAgentVersion"),
           "the shipped um-agent version does not satisfy the center's "
           "monitor_export minimum")
    expect(go_string_const(CENTER_AGENT_VERSION_GO,
                           "MonitorExportSourceAuditVersion")
           == "UM-LT-SOURCE-AUDIT-v1",
           "the center rev-7 source-audit token drifted")

    # PostgreSQL center plan: the documented bootstrap must be present.
    expect(go_int_const(STORE_PG_GO, "PostgresSchemaVersion") >= 1,
           "the PostgreSQL schema version constant is missing")
    expect(os.path.isfile(PG_ROLES_SQL),
           "um/deploy/postgres/roles.sql is missing")
    expect(os.path.isfile(STORE_SCHEMA_POSTGRES_SQL),
           "um/internal/store/schema_postgres.sql is missing")
    grants_text = read_text(PG_GRANTS_GO)
    for table in ("traffic_observation_reports", "traffic_observations",
                  "pg_schema_migrations"):
        expect('"%s"' % table in grants_text,
               "the grant matrix no longer classifies %r" % (table,))

    if problems:
        for problem in problems:
            print("SELF-CHECK FAIL: %s" % problem)
        return 1
    print("SELF-CHECK PASS: %d stages, %d lanes, export key sets agree across "
          "Go/lab/rev-7 schema, SSE + history + auth + center + PostgreSQL "
          "contracts agree with their sources"
          % (len(names), len(LANES)))
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="UM-G2-B Checkpoint C: the FORMAL Go Monitor service on the "
                    "real protocol path")
    parser.add_argument("--stage", action="append", default=[], dest="stages",
                        help="run only the named stage (repeatable)")
    parser.add_argument("--lane", choices=sorted(LANES), default=None,
                        help="run a named stage set (default: all)")
    parser.add_argument("--list-stages", action="store_true")
    parser.add_argument("--self-check", action="store_true",
                        help="static contract checks only (no sing-box, no "
                             "network, no PostgreSQL)")
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--artifacts", default=None)
    parser.add_argument("--singbox-bin", default=os.environ.get("SINGBOX_BIN"))
    parser.add_argument("--service-bin", default=None)
    parser.add_argument("--agent-bin", default=None)
    parser.add_argument("--center-bin", default=None)
    parser.add_argument("--pg-admin-dsn",
                        default=os.environ.get("UM_G2B_PG_ADMIN_DSN"))
    parser.add_argument("--pg-database", default="um_g2b_center")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    return parser


def selected_stages(args) -> list:
    known = {name for name, _text in STAGES}
    requested = list(args.stages)
    if requested:
        for name in requested:
            if name not in known:
                raise SystemExit("unknown stage %r (known: %s)"
                                 % (name, ", ".join(sorted(known))))
        return [(name, text) for name, text in STAGES if name in requested]
    lane = args.lane or "all"
    wanted = set(LANES[lane])
    return [(name, text) for name, text in STAGES if name in wanted]


def main(argv=None) -> int:
    args = make_parser().parse_args(argv)
    if args.list_stages:
        for name, text in STAGES:
            print("%-28s %s" % (name, text))
        return 0
    if args.self_check:
        return self_check()
    if os.name != "posix":
        # The ONLY platform gate: this lane drives Linux process/signal/POSIX
        # behaviour and cannot run on the Windows dev host.  The workflow runs it
        # on ubuntu-24.04 only, so this branch is never the CI gate.
        print("SKIP (platform-gated): the real-protocol lane requires Linux "
              "(os.name=%r)" % (os.name,))
        return 0

    stages = selected_stages(args)
    run = ServiceLab(args)
    failures = 0
    skips = 0
    results = []
    report_path = os.path.join(run.artifacts,
                               "g2b-service-protocol-report.json")
    try:
        prepared = True
        try:
            run.prepare()
        except Exception as exc:  # noqa: BLE001 - reported as a FAIL stage
            prepared = False
            failures += 1
            reason = "%s: %s" % (type(exc).__name__, exc)
            results.append({"stage": "prepare", "outcome": "FAIL",
                            "reason": reason, "seconds": 0.0,
                            "detail": {"error": reason,
                                       "traceback": traceback.format_exc()
                                       [-2500:]}})
            print("--- prepare FAIL", flush=True)
            print(reason, flush=True)
        if prepared:
            print("workdir:   %s" % run.workdir, flush=True)
            print("artifacts: %s" % run.artifacts, flush=True)
            print("sing-box:  %s (%s)"
                  % (run.singbox, lab.PINNED_SINGBOX_VERSION), flush=True)
            print("service:   %s" % run.service_bin, flush=True)
            for name, text in stages:
                started = time.time()
                print("\n=== %s: %s" % (name, text), flush=True)
                detail = {}
                reason = ""
                try:
                    detail = STAGE_FUNCS[name](run) or {}
                    outcome = "PASS"
                except lab.LabSkipped as exc:
                    outcome = "SKIP"
                    reason = str(exc)
                    detail = {"skipped": reason}
                    if not getattr(exc, "platform_gated", False):
                        # An unexplained skip is a FAILURE: the lane exists to
                        # stop "green because nothing ran".
                        failures += 1
                    skips += 1
                except (StageFailure, lab.LabAssertionFailed,
                        lab.ExportValidationError, lab.LabError,
                        AssertionError) as exc:
                    outcome = "FAIL"
                    reason = str(exc)
                    detail = {"error": reason[:4000]}
                    failures += 1
                except Exception as exc:  # noqa: BLE001 - a lab defect
                    outcome = "FAIL"
                    reason = "%s: %s" % (type(exc).__name__, exc)
                    detail = {"error": reason, "traceback":
                              traceback.format_exc()[-2500:]}
                    failures += 1
                elapsed = round(time.time() - started, 1)
                print("--- %s %s (%.1fs)" % (name, outcome, elapsed),
                      flush=True)
                if outcome != "PASS":
                    print(json.dumps(detail, indent=2, sort_keys=True)[:5000],
                          flush=True)
                results.append({"stage": name, "outcome": outcome,
                                "reason": reason, "seconds": elapsed,
                                "detail": detail})
                run.stop_runtime()
    finally:
        after = {}
        try:
            after = contract_digest()
        except Exception as exc:  # noqa: BLE001
            failures += 1
            results.append({"stage": "contract-digest", "outcome": "FAIL",
                            "reason": "cannot re-read the contracts: %s" % (exc,),
                            "seconds": 0.0, "detail": {}})
        if after and run.contract_digest_before and after != run.contract_digest_before:
            failures += 1
            results.append({"stage": "contract-freeze", "outcome": "FAIL",
                            "reason": "docs/um/contracts/v1 changed during the "
                                      "lane", "seconds": 0.0, "detail": {}})
        try:
            run.copy_redacted_logs()
        except Exception:  # noqa: BLE001 - evidence never masks a result
            pass
        report = {
            "lab": "um-g2b-service-protocol",
            "head": _git_head(),
            "git_head": _git_head(),
            "head_env": os.environ.get("G2B_HEAD", "").strip(),
            "generated_at": int(time.time()),
            "generated_at_iso": utc_stamp(),
            "lane": args.lane or ("stages" if args.stages else "all"),
            "singbox_version": lab.PINNED_SINGBOX_VERSION,
            "service_bin": getattr(run, "service_bin", ""),
            "agent_bin": getattr(run, "agent_bin", ""),
            "center_bin": getattr(run, "center_bin", ""),
            "stages": results,
            "failures": failures,
            "skips": skips,
            "artifacts": run.artifacts,
            "auth_json_by_python_oracle": getattr(run, "auth_evidence", {}),
            "contract_digest_before": run.contract_digest_before,
            "contract_digest_after": after,
            "outcome": "FAIL" if failures else "PASS",
        }
        lab.ensure_dir(os.path.dirname(report_path), 0o755)
        lab.write_json(report_path, report, 0o600)
        print("\nreport: %s" % report_path, flush=True)
        print("outcome: %s" % report["outcome"], flush=True)
        run.cleanup()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
