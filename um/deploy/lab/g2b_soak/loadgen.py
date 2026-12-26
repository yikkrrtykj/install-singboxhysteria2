#!/usr/bin/env python3
"""ACTIVE data-plane load generation for the UM-G2-B Checkpoint D soak.

This module is the part the previous 64-minute soak did not have. That run drove
the HTTP/DARK service plane only (``docs/um/um-127/25-um-g2b-b2-checkpoint.md``
section 11: "collector DARK/STALE ... not a data-plane measurement"). Here the
load is REAL at both ends:

* ``ChurnWorker`` opens and closes REAL connections through the pinned sing-box
  socks inbounds (``lab.run_curl_socks``): each curl process establishes a real
  Reality/XTLS or Hysteria2/QUIC connection to the real sing-box server, which
  emits connection events on the official ``service.api`` stream that the
  collector consumes. ``HoldWorker`` keeps a few connections open across ticks so
  the active-connection gauge is exercised too.
* ``HttpReader`` drives the real dashboard reads concurrently (session,
  snapshot, incidents, diagnostics/timeline) and records per-route latency.
* ``SseReader`` consumes the real ``/api/v1/stream`` server-sent-events route
  (``um/internal/monitorcore/monitorweb/routes.go:71``) and counts snapshot
  frames.
* ``AuthChurn`` exercises login/logout repeatedly (the logout route is
  session+CSRF, so the churn uses the real CSRF header the server documents at
  ``um/internal/monitorcore/monitorweb/server.go:319``).
* ``ExportWatcher`` validates the ACTIVE restricted traffic export every few
  seconds with the frozen contract validator from the shared lab library
  (``um/deploy/lab/um_lt_lab_lib.py:1602``), so a writer that silently stops
  producing a fresh document is caught.

Every counter is declared in ``g2b_soak.evidence.COUNTER_KEYS``; an unknown key
raises instead of being accumulated, which is what keeps "zero unclassified
errors" checkable.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.request

from . import evidence

try:  # the shared lab library is on sys.path because the driver puts it there
    import um_lt_lab_lib as lab
except ImportError:  # pragma: no cover - only for standalone imports
    lab = None


def require_lab():
    if lab is None:
        raise RuntimeError(
            "g2b_soak.loadgen requires um/deploy/lab on sys.path (the driver "
            "adds it before importing this package)")
    return lab


# ---------------------------------------------------------------------------
# Counters and latency windows
# ---------------------------------------------------------------------------


class Counters(object):
    """Thread-safe counter bag over the CLOSED registry in evidence.py."""

    def __init__(self):
        self._lock = threading.Lock()
        self._values = {key: 0 for key in evidence.COUNTER_KEYS}

    def incr(self, key, amount=1):
        if key not in self._values:
            raise KeyError(
                "%r is not a registered soak counter; add it to "
                "evidence.COUNTER_KEYS and to a classification bucket first"
                % (key,))
        with self._lock:
            self._values[key] += int(amount)

    def add(self, key, amount):
        self.incr(key, amount)

    def snapshot(self):
        with self._lock:
            return dict(self._values)

    def delta(self, previous):
        current = self.snapshot()
        return {key: current[key] - int(previous.get(key, 0))
                for key in current}


class LatencyWindow(object):
    """Per-route latency accumulator; ``close()`` returns stats and resets.

    This mirrors the accepted 64-minute evidence convention: one window per
    minute, per-route median and p95 (``http-windows.jsonl`` in
    ``docs/um/um-127/conformance/g2b-b2-soak/``).
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._samples = {}

    def record(self, route, milliseconds):
        with self._lock:
            self._samples.setdefault(route, []).append(float(milliseconds))

    def close(self):
        with self._lock:
            samples = self._samples
            self._samples = {}
        return {route: evidence.latency_stats(values)
                for route, values in sorted(samples.items())}


# ---------------------------------------------------------------------------
# HTTP helpers shared by the readers, the sampler and the capacity probes
# ---------------------------------------------------------------------------


def request_json(client, method, url, body=None, headers=None, timeout=20.0):
    """One HTTP round trip: ``(status, document, elapsed_ms)``.

    The client is the cookie-aware ``lab.HttpClient``; a non-2xx answer is a
    normal return value (the route status is the measurement), not an exception.
    """
    started = time.perf_counter()
    status, _response_headers, raw = client.request(
        method, url, body=body, headers=headers, timeout=timeout)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    document = None
    try:
        document = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        document = None
    return status, document, elapsed_ms


def login(client, base_url, password, timeout=20.0):
    """POST /api/v1/login; returns (status, elapsed_ms, session_document_ok)."""
    status, document, elapsed = request_json(
        client, "POST", base_url + "/api/v1/login",
        body={"password": password}, timeout=timeout)
    return status, elapsed, document


def session_csrf(client, base_url, timeout=20.0):
    """Read the CSRF token from the session probe (requires a live session)."""
    status, document, _elapsed = request_json(
        client, "GET", base_url + "/api/v1/session", timeout=timeout)
    if status != 200 or not isinstance(document, dict):
        return None
    token = document.get("csrf_token")
    return token if isinstance(token, str) else None


# ---------------------------------------------------------------------------
# REAL connection churn through the pinned sing-box socks inbounds
# ---------------------------------------------------------------------------


class ChurnWorker(object):
    """Open/close REAL proxy connections for the whole run.

    One request == one real connection to the real sing-box inbound (curl is a
    fresh process per request, so no connection is reused). Success and failure
    both mean the connection was opened and closed, which is the churn the
    collector is supposed to observe.
    """

    def __init__(self, name, socks_port, payload_port, counters, stop_event,
                 payload_sizes=(4096, 16384, 65536), pace=0.2, max_time=20.0):
        self.name = name
        self.socks_port = socks_port
        self.payload_port = payload_port
        self.payload_sizes = tuple(payload_sizes)
        self.counters = counters
        self.stop_event = stop_event
        self.pace = float(pace)
        self.max_time = float(max_time)
        self.thread = None
        self._sequence = 0

    def start(self):
        self.thread = threading.Thread(
            target=self._run, name=self.name, daemon=True)
        self.thread.start()
        return self

    def _run(self):
        lab_module = require_lab()
        while not self.stop_event.is_set():
            size = self.payload_sizes[self._sequence % len(self.payload_sizes)]
            self._sequence += 1
            url = "http://127.0.0.1:%d/payload/%d" % (self.payload_port, size)
            self.counters.incr("load_attempts")
            try:
                result = lab_module.run_curl_socks(
                    self.socks_port, url, max_time=self.max_time)
            except Exception as exc:  # noqa: BLE001 - a lab defect, not a product one
                self.counters.incr("worker_errors")
                print("[load] %s curl helper failed: %s" % (self.name, exc),
                      flush=True)
                self.stop_event.wait(1.0)
                continue
            if result.ok:
                self.counters.incr("load_ok")
                self.counters.incr("load_bytes", result.size_download)
            else:
                self.counters.incr("load_fail")
            self.stop_event.wait(self.pace)

    def join(self, timeout):
        if self.thread is not None:
            self.thread.join(timeout=timeout)


class HoldWorker(ChurnWorker):
    """Keep REAL long-lived connections open across minute boundaries.

    ``/slow`` is served by ``lab.PayloadServer`` and streams for several seconds,
    so the active-connection gauge and the UPDATE event cadence are both
    exercised instead of only NEW/CLOSE pairs.
    """

    def _run(self):
        lab_module = require_lab()
        while not self.stop_event.is_set():
            url = ("http://127.0.0.1:%d/slow?size=262144&delay=6.0"
                   % (self.payload_port,))
            self.counters.incr("load_attempts")
            try:
                result = lab_module.run_curl_socks(
                    self.socks_port, url, max_time=40.0)
            except Exception as exc:  # noqa: BLE001
                self.counters.incr("worker_errors")
                print("[load] %s hold failed: %s" % (self.name, exc), flush=True)
                self.stop_event.wait(1.0)
                continue
            if result.ok:
                self.counters.incr("load_ok")
                self.counters.incr("load_bytes", result.size_download)
            else:
                self.counters.incr("load_fail")
            self.stop_event.wait(0.5)


# ---------------------------------------------------------------------------
# Concurrent HTTP readers
# ---------------------------------------------------------------------------


class HttpReader(object):
    """One independent authenticated reader thread.

    Each reader owns its own cookie jar, logs in once, then reads the four
    documented routes in a loop. A 401 means the session was dropped (a real
    observable), so the reader logs in again and counts it; every other non-200
    status is an unexpected error.
    """

    ROUTES = (
        ("/api/v1/session", "session", "session_requests"),
        ("/api/v1/snapshot", "snapshot", "snapshot_requests"),
        ("/api/v1/incidents?limit=50", "incidents", "incidents_requests"),
        ("/api/v1/diagnostics/timeline?limit=500", "timeline",
         "timeline_requests"),
    )

    def __init__(self, name, base_url, password, counters, latency, stop_event,
                 pace=0.25):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.password = password
        self.counters = counters
        self.latency = latency
        self.stop_event = stop_event
        self.pace = float(pace)
        self.thread = None
        self.client = None

    def start(self):
        # Create the client in the calling thread too: urllib's opener is only
        # safe when each thread uses its own instance, and this also lets the
        # driver probe readiness with the same object before load starts.
        lab_module = require_lab()
        self.client = lab_module.HttpClient()
        self.thread = threading.Thread(
            target=self._run, name=self.name, daemon=True)
        self.thread.start()
        return self

    def _login(self):
        status, elapsed, document = login(
            self.client, self.base_url, self.password)
        if status == 200:
            self.counters.incr("login_ok")
            return True
        self.counters.incr("login_fail")
        print("[load] %s login failed: status=%s body=%r"
              % (self.name, status, document), flush=True)
        return False

    def _run(self):
        while not self.stop_event.is_set():
            if not self._login():
                self.stop_event.wait(2.0)
                continue
            break
        while not self.stop_event.is_set():
            for path, route, request_counter in self.ROUTES:
                if self.stop_event.is_set():
                    return
                try:
                    status, document, elapsed = request_json(
                        self.client, "GET", self.base_url + path)
                except Exception as exc:  # noqa: BLE001
                    self.counters.incr("worker_errors")
                    print("[load] %s %s failed: %s"
                          % (self.name, route, exc), flush=True)
                    self.stop_event.wait(1.0)
                    continue
                self.counters.incr(request_counter)
                if status == 200 and isinstance(document, (dict, list)):
                    self.latency.record(route, elapsed)
                    if route == "snapshot":
                        self.counters.incr("snapshot_200")
                    elif route == "incidents":
                        self.counters.incr("incidents_200")
                    elif route == "timeline":
                        self.counters.incr("timeline_200")
                elif status == 401 and route in ("snapshot", "incidents",
                                                 "timeline", "session"):
                    # The session expired or was dropped: re-authenticate. This
                    # is the documented behaviour of the session gate, and the
                    # re-login is counted by _login() rather than silently
                    # retried with the same dead cookie.
                    self._login()
                else:
                    self.counters.incr("http_unexpected")
                    print("[load] %s %s unexpected status=%s"
                          % (self.name, route, status), flush=True)
                self.stop_event.wait(self.pace)

    def join(self, timeout):
        if self.thread is not None:
            self.thread.join(timeout=timeout)


class AuthChurn(object):
    """Real login/logout churn on the authenticated surface.

    The logout route is session+CSRF (``monitorweb/server.go`` gate 8), so the
    churn sends the documented ``X-CSRF-Token`` header. The cycle is: login ->
    session probe (CSRF) -> logout. No credential is ever printed.
    """

    def __init__(self, name, base_url, password, counters, stop_event,
                 interval=30.0):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.password = password
        self.counters = counters
        self.stop_event = stop_event
        self.interval = float(interval)
        self.thread = None

    def start(self):
        lab_module = require_lab()
        self.client = lab_module.HttpClient()
        self.thread = threading.Thread(
            target=self._run, name=self.name, daemon=True)
        self.thread.start()
        return self

    def _run(self):
        while not self.stop_event.is_set():
            try:
                status, _elapsed, _document = login(
                    self.client, self.base_url, self.password)
                if status != 200:
                    self.counters.incr("login_fail")
                    print("[load] auth-churn login status=%s" % status,
                          flush=True)
                    self.stop_event.wait(5.0)
                    continue
                self.counters.incr("login_ok")
                csrf = session_csrf(self.client, self.base_url)
                if csrf:
                    status, _document, _elapsed = request_json(
                        self.client, "POST", self.base_url + "/api/v1/logout",
                        body={}, headers={"X-CSRF-Token": csrf})
                    if status == 200:
                        self.counters.incr("logout_ok")
                    else:
                        self.counters.incr("http_unexpected")
                        print("[load] auth-churn logout status=%s" % status,
                              flush=True)
            except Exception as exc:  # noqa: BLE001
                self.counters.incr("worker_errors")
                print("[load] auth-churn failed: %s" % exc, flush=True)
            self.stop_event.wait(self.interval)

    def join(self, timeout):
        if self.thread is not None:
            self.thread.join(timeout=timeout)


# ---------------------------------------------------------------------------
# SSE reader (the dashboard's live view)
# ---------------------------------------------------------------------------


class SseReader(object):
    """Consume ``/api/v1/stream`` and count ``event: snapshot`` frames.

    The stream is the real one: the initial body is ``retry: 3000`` and each
    publication is one SSE frame (``monitorweb`` stream route / the Go service's
    ``surface_stream.go``). Every ``reconnect_seconds`` the reader drops and
    reconnects on purpose: the session is revalidated before every frame, so a
    reconnect is the cheapest way to prove the gate still admits a live session.
    """

    def __init__(self, name, base_url, password, counters, stop_event,
                 reconnect_seconds=120.0, read_timeout=20.0):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.password = password
        self.counters = counters
        self.stop_event = stop_event
        self.reconnect_seconds = float(reconnect_seconds)
        self.read_timeout = float(read_timeout)
        self.thread = None
        self._document_lock = threading.Lock()
        self._last_document = None
        self._last_document_epoch = None

    def last_document(self):
        """Newest snapshot DOCUMENT parsed from an SSE frame, or (None, None).

        The stream frame body is the broker's `publication.JSON`, i.e. the pyval
        encoding of the same tracker document `GET /api/v1/snapshot` is supposed
        to return. Keeping the newest one gives the sampler a correct data-plane
        document even when the HTTP snapshot route's JSON encoding is defective
        (see the driver's snapshot-encoding fallback).
        """
        with self._document_lock:
            return self._last_document_epoch, self._last_document

    def start(self):
        self.thread = threading.Thread(
            target=self._run, name=self.name, daemon=True)
        self.thread.start()
        return self

    def _open(self):
        # The session cookie was stored in THIS client's jar by the login above.
        # A second HttpClient here would carry an empty jar and the session gate
        # would answer the stream with 401 (caught by the local SSE test).
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.client.jar))
        request = urllib.request.Request(
            self.base_url + "/api/v1/stream", method="GET")
        return opener.open(request, timeout=self.read_timeout)

    def _run(self):
        lab_module = require_lab()
        while not self.stop_event.is_set():
            # A fresh client per connection keeps the reconnect path honest.
            self.client = lab_module.HttpClient()
            status, _elapsed, _document = login(
                self.client, self.base_url, self.password)
            if status != 200:
                self.counters.incr("login_fail")
                self.stop_event.wait(2.0)
                continue
            self.counters.incr("login_ok")
            try:
                response = self._open()
            except Exception as exc:  # noqa: BLE001
                self.counters.incr("sse_errors")
                print("[load] sse connect failed: %s" % exc, flush=True)
                self.stop_event.wait(1.0)
                continue
            self.counters.incr("sse_connects")
            opened = time.time()
            frames = 0
            try:
                while not self.stop_event.is_set():
                    if time.time() - opened >= self.reconnect_seconds:
                        self.counters.incr("sse_reconnects")
                        break
                    try:
                        line = response.readline()
                    except (socket.timeout, TimeoutError):
                        self.counters.incr("sse_empty_windows")
                        break
                    if not line:
                        break
                    if line.startswith(b"event: snapshot"):
                        frames += 1
                        self.counters.incr("sse_frames")
                    elif line.startswith(b"data: "):
                        # One line of JSON per frame (both runtimes encode the
                        # pyval document compactly; no raw newline can appear).
                        try:
                            document = json.loads(
                                line[len(b"data: "):].decode("utf-8"))
                        except (ValueError, UnicodeDecodeError):
                            document = None
                        if isinstance(document, dict):
                            with self._document_lock:
                                self._last_document = document
                                self._last_document_epoch = time.time()
            except Exception as exc:  # noqa: BLE001
                self.counters.incr("sse_errors")
                print("[load] sse read failed: %s" % exc, flush=True)
            finally:
                try:
                    response.close()
                except OSError:
                    pass
            if frames == 0:
                self.counters.incr("sse_empty_windows")
            self.stop_event.wait(0.5)

    def join(self, timeout):
        if self.thread is not None:
            self.thread.join(timeout=timeout)


# ---------------------------------------------------------------------------
# Active restricted traffic-export watcher
# ---------------------------------------------------------------------------


class ExportWatcher(object):
    """Validate the live restricted export file every few seconds.

    The file is the ACTIVE writer's output: the service's export writer publishes
    on every broker tick. Validation uses the frozen contract validator
    (``lab.validate_export_file``), so this records the writer's sequence,
    freshness and per-inbound observed bytes rather than just a file size.
    """

    def __init__(self, path, counters, stop_event, interval=15.0,
                 grace_seconds=45.0):
        self.path = path
        self.counters = counters
        self.stop_event = stop_event
        self.interval = float(interval)
        self.grace_deadline = time.time() + float(grace_seconds)
        self._lock = threading.Lock()
        self._state = {"present": False, "valid": False}
        self.thread = None
        self.started = None

    def start(self):
        self.started = time.time()
        self.thread = threading.Thread(
            target=self._run, name="export-watcher", daemon=True)
        self.thread.start()
        return self

    def state(self):
        with self._lock:
            return dict(self._state)

    def _run(self):
        lab_module = require_lab()
        previous_sequence = None
        while not self.stop_event.is_set():
            self.counters.incr("export_checks")
            now = time.time()
            state = {"epoch": now, "present": os.path.isfile(self.path),
                     "valid": False}
            if not state["present"]:
                if now < self.grace_deadline:
                    state["reason"] = "waiting for the first publication"
                else:
                    self.counters.incr("export_invalid")
                    state["reason"] = "export file is missing"
            else:
                try:
                    template = lab_module.validate_export_file(self.path)
                except Exception as exc:  # noqa: BLE001 - any contract breach
                    self.counters.incr("export_invalid")
                    state["reason"] = str(exc)[:400]
                else:
                    self.counters.incr("export_valid")
                    sequence = int(template.get("sequence") or 0)
                    if previous_sequence is not None and sequence < previous_sequence:
                        self.counters.incr("export_sequence_regressions")
                    previous_sequence = sequence
                    state.update({
                        "valid": True,
                        "bytes": len(template.get("raw_bytes") or b""),
                        "sequence": sequence,
                        "source_epoch": template.get("source_epoch"),
                        "generated_at": template.get("generated_at"),
                        "monitor_stale": template.get("monitor_stale"),
                        "age_seconds": round(
                            now - float(template.get("generated_at") or now), 3),
                        # validate_export_document normalizes each inbound row to
                        # FLAT counters: `uplink`/`downlink` are the observed byte
                        # ints (or None), and the rates live in `uplink_rate` /
                        # `downlink_rate`. They are not nested objects.
                        "inbounds": [
                            {"inbound_tag": row.get("inbound_tag"),
                             "kind": row.get("kind"),
                             "quality": row.get("quality"),
                             "observed_uplink_bytes": row.get("uplink"),
                             "observed_downlink_bytes": row.get("downlink")}
                            for row in template.get("inbounds") or []],
                    })
            with self._lock:
                self._state = state
            self.stop_event.wait(self.interval)

    def join(self, timeout):
        if self.thread is not None:
            self.thread.join(timeout=timeout)


# ---------------------------------------------------------------------------
# Load controller
# ---------------------------------------------------------------------------


class LoadController(object):
    """Starts/stops every load component against one monitor runtime."""

    def __init__(self, base_url, password, payload_port, socks_ports,
                 export_path=None, churn_workers=4, hold_workers=1,
                 http_readers=2, sse_readers=1, auth_churn=True, pace=0.2,
                 counters=None, latency=None):
        self.base_url = base_url.rstrip("/")
        self.password = password
        self.payload_port = payload_port
        self.socks_ports = list(socks_ports)
        self.export_path = export_path
        self.churn_workers = int(churn_workers)
        self.hold_workers = int(hold_workers)
        self.http_readers = int(http_readers)
        self.sse_readers = int(sse_readers)
        self.auth_churn_enabled = bool(auth_churn)
        self.pace = float(pace)
        self.counters = counters or Counters()
        self.latency = latency or LatencyWindow()
        self.stop_event = threading.Event()
        self._workers = []
        self._threads = []
        self._sse_readers = []
        self._watcher = None

    def _track(self, worker):
        self._workers.append(worker)
        if getattr(worker, "thread", None) is not None:
            self._threads.append(worker.thread)
        return worker

    def start(self):
        for index in range(self.churn_workers):
            socks = self.socks_ports[index % len(self.socks_ports)]
            self._track(ChurnWorker(
                "churn-%02d" % index, socks, self.payload_port,
                self.counters, self.stop_event, pace=self.pace).start())
        for index in range(self.hold_workers):
            socks = self.socks_ports[index % len(self.socks_ports)]
            self._track(HoldWorker(
                "hold-%02d" % index, socks, self.payload_port,
                self.counters, self.stop_event, pace=0.5).start())
        for index in range(self.http_readers):
            self._track(HttpReader(
                "http-%02d" % index, self.base_url, self.password,
                self.counters, self.latency, self.stop_event).start())
        for index in range(self.sse_readers):
            reader = SseReader(
                "sse-%02d" % index, self.base_url, self.password,
                self.counters, self.stop_event).start()
            self._sse_readers.append(reader)
            self._track(reader)
        if self.auth_churn_enabled:
            self._track(AuthChurn(
                "auth-churn", self.base_url, self.password,
                self.counters, self.stop_event).start())
        if self.export_path:
            self._watcher = ExportWatcher(
                self.export_path, self.counters, self.stop_event).start()
            if self._watcher.thread is not None:
                self._threads.append(self._watcher.thread)
        return self

    def export_state(self):
        return self._watcher.state() if self._watcher else {"present": False}

    def latest_service_snapshot(self):
        """Newest correct snapshot DOCUMENT seen on any SSE stream, or None.

        Used as the data-plane document source when the HTTP snapshot route's
        JSON encoding is defective (the driver records that as a finding).
        """
        best = None
        best_epoch = None
        for reader in self._sse_readers:
            epoch, document = reader.last_document()
            if not isinstance(document, dict) or epoch is None:
                continue
            if best_epoch is None or epoch > best_epoch:
                best, best_epoch = document, epoch
        return best

    def stop(self, timeout=60.0):
        self.stop_event.set()
        if self._watcher is not None:
            self._watcher.join(timeout)
        for worker in self._workers:
            worker.join(timeout)
        alive = [thread.name for thread in self._threads
                 if thread.is_alive()]
        if alive:
            # A component that could not be stopped is an instrumentation
            # failure, not a quiet success: make it visible in the verdict.
            self.counters.incr("worker_errors")
        return {"threads_stopped": len(self._workers), "threads_alive": alive}
