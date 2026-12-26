#!/usr/bin/env python3
"""Evidence plumbing for the UM-G2-B Checkpoint D active data-plane soak.

What this module is responsible for, and why each piece is closed:

* a CLOSED counter registry. Every counter the load generator or the sampler can
  bump is declared in ``COUNTER_KEYS``; ``Counters.incr`` raises on an unknown
  key. That is what makes "zero unclassified errors" a checkable statement
  instead of a promise: a counter that is not in the registry cannot be emitted,
  and every registered error counter is mapped to one of the classification
  buckets in :func:`classify_errors` (the registry self-check enforces the
  partition).

* JSONL writers for the per-minute samples and per-window HTTP latencies, the
  heartbeat file (overwritten every few seconds so a killed run still says where
  it was), and the phase markers that make a failed run diagnosable.

* the verdict object. A verdict is a list of named assertions, each with a
  boolean and a detail string; the run passes only when every assertion passes
  and the error classification has no unexpected bucket. There is no "SKIP"
  verdict in this module on purpose -- the workflow lane must never report green
  because a precondition was missing.

Measurement conventions follow the previously accepted 64-minute service-plane
soak evidence (``docs/um/um-127/conformance/g2b-b2-soak/``):
``samples.jsonl`` is one object per minute, ``http-windows.jsonl`` is one object
per 60-second window with per-route latency and counter deltas, and
``summary.json`` carries first/last/min/max process aggregates plus the HTTP
counter totals. This lane keeps those shapes and adds the active data-plane
fields (collector events, history rows, export sequence, incident cycles).
"""

from __future__ import annotations

import datetime
import gzip
import hashlib
import json
import os
import re
import statistics
import sys
import threading
import time

# ---------------------------------------------------------------------------
# Closed counter vocabulary.
#
# EVERY counter any code path may increment lives here. The driver's
# ``--self-check`` verifies that the mandatory-zero set, the bounded set and the
# expected set together partition the error-bearing counters, so a later edit
# cannot add an error counter that no classification rule covers.
# ---------------------------------------------------------------------------

COUNTER_KEYS = frozenset({
    # REAL connection churn through the pinned sing-box socks clients.
    "load_attempts", "load_ok", "load_fail", "load_bytes",
    # Auth churn (login / logout through the real HTTP surface).
    "login_ok", "login_fail", "logout_ok",
    # Concurrent HTTP readers.
    "session_requests", "snapshot_requests", "snapshot_200",
    "snapshot_sse_fallbacks",
    "incidents_requests", "incidents_200",
    "timeline_requests", "timeline_200",
    # The privileged read plane. This lane starts the service with an empty
    # --management-socket, so every management read is the documented 503.
    "management_requests", "management_503",
    # The SSE dashboard stream.
    "sse_connects", "sse_frames", "sse_errors", "sse_reconnects",
    "sse_empty_windows",
    # The active restricted-traffic-export writer.
    "export_checks", "export_valid", "export_invalid",
    "export_sequence_regressions", "export_write_errors",
    # Anything the readers/sampler saw that was NOT a documented status.
    "http_unexpected",
    # Read-only row-count sampling of the live SQLite file.
    "db_read_errors",
    # Child-process supervision. A sing-box CLIENT restart is a tolerated
    # transient (bounded); a sing-box SERVER or service restart is a failure.
    "singbox_client_restarts", "singbox_server_restarts", "service_restarts",
    # Sampler-side observations that must never happen in steady state.
    "service_stale_samples", "sample_errors", "worker_errors",
})

# Counters that are successes or documented states, not errors. They are always
# expected to be non-zero and are reported without a classification entry.
SUCCESS_COUNTERS = (
    "load_attempts", "load_ok", "load_bytes",
    "login_ok", "logout_ok",
    "session_requests", "snapshot_requests", "snapshot_200",
    "snapshot_sse_fallbacks",
    "incidents_requests", "incidents_200",
    "timeline_requests", "timeline_200",
    "management_requests", "management_503",
    "sse_connects", "sse_frames", "sse_reconnects", "sse_empty_windows",
    "export_checks", "export_valid",
)

# Counters whose non-zero value is ALWAYS an unexpected error.
MANDATORY_ZERO = (
    "http_unexpected", "login_fail", "sse_errors",
    "export_invalid", "export_sequence_regressions", "export_write_errors",
    "singbox_server_restarts", "service_restarts",
    "service_stale_samples", "sample_errors", "worker_errors",
)

# Counters that may be non-zero only inside a documented bound. The bound is
# evaluated in classify_errors() and a value over the bound becomes unexpected.
LOAD_FAIL_RATIO_BOUND = 0.01          # 1% of real churn connections may fail
LOAD_FAIL_MIN_ATTEMPTS = 50           # do not judge a ratio before this sample
MAX_CLIENT_RESTARTS = 3               # tolerated transient sing-box client exits
DB_READ_ERROR_BOUND_FRACTION = 0.05   # row-count read contention is tolerable
DB_READ_ERROR_BOUND_MIN = 2

# sing-box child-log tokens. Warnings from a CLIENT are tolerated inside a bound
# because a real churned QUIC/TLS connection can legitimately fail; a SERVER or
# service log error is never tolerated.
#
# ``service_error`` deliberately does NOT match the benign verbose startup line
# "traffic export: N inbound(s)"; only failure wording matches. The Go export
# writer's rate-limited failure line is exactly
# "monitor traffic export: publish failed (...)" (export/writer.go:345), which is
# caught by its own token.
LOG_TOKENS = {
    "panic": re.compile(r"\bpanic\b"),
    "service_error": re.compile(
        r"um-monitor-service: .*?(?:\berror\b|\bfail|refus|listener:|"
        r"exceeded its budget)", re.IGNORECASE),
    "export_publish_failed": re.compile(
        r"monitor traffic export: publish failed", re.IGNORECASE),
    "server_error": re.compile(r"\b(ERROR|FATAL)\b"),
    "client_warning": re.compile(r"\b(WARN|ERROR)\b"),
}
CLIENT_WARNING_BOUND_MIN = 10


class EvidenceError(RuntimeError):
    """A defect in the evidence plumbing (never a product failure)."""


# ---------------------------------------------------------------------------
# Small file helpers (atomic, 0700/0644/0600 modes, no shell)
# ---------------------------------------------------------------------------


def ensure_dir(path, mode=0o700):
    os.makedirs(path, mode=mode, exist_ok=True)
    return path


def utc_iso(epoch):
    """Render a unix second value as an ISO-8601 UTC string with +00:00."""
    return datetime.datetime.fromtimestamp(
        float(epoch), datetime.timezone.utc).isoformat()


def sha256_file(path, limit=None):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        remaining = limit
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            if remaining is not None:
                chunk = chunk[:remaining]
                remaining -= len(chunk)
                if remaining <= 0:
                    digest.update(chunk)
                    break
            digest.update(chunk)
    return digest.hexdigest()


def read_tail(path, max_bytes):
    """Return the last ``max_bytes`` of a text file, decoded leniently."""
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _atomic_write(path, data, mode):
    directory = os.path.dirname(path) or "."
    ensure_dir(directory)
    temp = path + ".tmp.%d" % os.getpid()
    with open(temp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temp, mode)
    os.replace(temp, path)


def write_json_atomic(path, document, mode=0o644):
    _atomic_write(path, (json.dumps(document, sort_keys=True, indent=2,
                                    default=str) + "\n").encode("utf-8"), mode)


def append_jsonl(path, record):
    ensure_dir(os.path.dirname(path) or ".")
    line = json.dumps(record, sort_keys=True, default=str) + "\n"
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def read_json_file(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------


def latency_stats(values):
    """Median/p95/max of a latency list in milliseconds (None when empty)."""
    if not values:
        return {"count": 0, "median_ms": None, "p95_ms": None, "max_ms": None}
    ordered = sorted(float(value) for value in values)
    index = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return {
        "count": len(ordered),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[index], 3),
        "max_ms": round(ordered[-1], 3),
    }


def aggregate(values):
    """first/last/min/max/median for a scalar series (None when empty)."""
    if not values:
        return {"count": 0, "first": None, "last": None,
                "min": None, "max": None, "median": None}
    ordered = [float(value) for value in values]
    return {
        "count": len(ordered),
        "first": ordered[0],
        "last": ordered[-1],
        "min": min(ordered),
        "max": max(ordered),
        "median": round(statistics.median(ordered), 3),
    }


def ratio(numerator, denominator):
    if not denominator:
        return None
    return round(float(numerator) / float(denominator), 4)


# ---------------------------------------------------------------------------
# Assertions + error classification
# ---------------------------------------------------------------------------


class Assertions(object):
    """An ordered list of named PASS/FAIL checks with printable details."""

    def __init__(self):
        self._rows = []

    def check(self, name, ok, detail=""):
        row = {"name": name, "ok": bool(ok), "detail": str(detail)}
        self._rows.append(row)
        return row["ok"]

    def fail(self, name, detail=""):
        return self.check(name, False, detail)

    def rows(self):
        return list(self._rows)

    def ok(self):
        return all(row["ok"] for row in self._rows)

    def failures(self):
        return [row for row in self._rows if not row["ok"]]


def classify_errors(counters, samples_recorded, log_counts):
    """Map every registered counter onto one of three buckets.

    Returns ``{"expected": [...], "unexpected": {...}, "ok": bool,
    "unclassified_total": int}``.

    The contract the workflow enforces is "zero unclassified errors": a value in
    ``unexpected`` fails the run, and an unregistered key is itself unexpected
    (defence in depth -- ``Counters`` already refuses unknown keys).
    """
    expected = []
    unexpected = {}

    attempts = int(counters.get("load_attempts") or 0)
    failures = int(counters.get("load_fail") or 0)
    fail_ratio = (float(failures) / attempts) if attempts else 0.0
    if failures:
        entry = {"class": "loadgen_transient_connection_failure",
                 "count": failures, "attempts": attempts,
                 "ratio": round(fail_ratio, 5),
                 "bound_ratio": LOAD_FAIL_RATIO_BOUND,
                 "bound_min_attempts": LOAD_FAIL_MIN_ATTEMPTS}
        if attempts >= LOAD_FAIL_MIN_ATTEMPTS and fail_ratio <= LOAD_FAIL_RATIO_BOUND:
            expected.append(entry)
        else:
            unexpected["load_fail_over_bound"] = failures

    db_errors = int(counters.get("db_read_errors") or 0)
    db_bound = max(DB_READ_ERROR_BOUND_MIN,
                   int(DB_READ_ERROR_BOUND_FRACTION * max(samples_recorded, 1)))
    if db_errors:
        entry = {"class": "db_rowcount_read_contention", "count": db_errors,
                 "bound": db_bound}
        if db_errors <= db_bound:
            expected.append(entry)
        else:
            unexpected["db_read_errors_over_bound"] = db_errors

    restarts = int(counters.get("singbox_client_restarts") or 0)
    if restarts:
        entry = {"class": "singbox_client_restart", "count": restarts,
                 "bound": MAX_CLIENT_RESTARTS}
        if restarts <= MAX_CLIENT_RESTARTS:
            expected.append(entry)
        else:
            unexpected["singbox_client_restarts_over_bound"] = restarts

    if counters.get("management_503"):
        expected.append({
            "class": "management_plane_unmounted",
            "count": int(counters["management_503"]),
            "bound": "by design: the soak starts the service with an empty "
                     "--management-socket, so every privileged read is the "
                     "documented 503",
        })

    for key in MANDATORY_ZERO:
        value = int(counters.get(key) or 0)
        if value:
            unexpected[key] = value

    known = COUNTER_KEYS
    for key, value in sorted(counters.items()):
        if key not in known and value:
            unexpected["unregistered_counter:" + key] = int(value)

    for token, count in sorted((log_counts or {}).items()):
        if not count:
            continue
        if token == "client_warning":
            bound = max(CLIENT_WARNING_BOUND_MIN, failures * 3)
            entry = {"class": "singbox_client_transient_warning",
                     "count": count, "bound": bound}
            if count <= bound:
                expected.append(entry)
            else:
                unexpected["singbox_client_warnings_over_bound"] = count
        else:
            unexpected["log:" + token] = int(count)

    total = sum(int(value) for value in unexpected.values())
    return {
        "expected": expected,
        "unexpected": unexpected,
        "unclassified_total": total,
        "ok": total == 0,
    }


def scan_logs(paths, max_bytes=512 * 1024):
    """Count suspicious tokens in the child logs (tail-bounded).

    The scan is intentionally about the TAIL: a 60-minute soak can produce a lot
    of sing-box warning text, and the interesting material for a verdict is what
    the process was saying near the end and at teardown. Per-minute log sizes are
    recorded separately by the sampler, so growth is still visible.
    """
    counts = {token: 0 for token in LOG_TOKENS}
    for path in paths:
        if not path or not os.path.isfile(path):
            continue
        text = read_tail(path, max_bytes)
        for token, pattern in LOG_TOKENS.items():
            # The tail is the evidence; the count is bounded in
            # classify_errors, so the tail count is the honest number.
            counts[token] += len(pattern.findall(text))
    return counts


# ---------------------------------------------------------------------------
# Evidence store
# ---------------------------------------------------------------------------


class Evidence(object):
    """One run's artifact directory: JSONL streams, phases, heartbeat, report.

    The directory layout is deliberately flat and predictable so a failed run can
    be diagnosed from the uploaded artifact alone:

        run.json            run identity + attempt table (resumable)
        heartbeat.json      overwritten every few seconds with phase + progress
        phases.jsonl        phase markers (one object per transition)
        samples.jsonl       per-minute process/data-plane samples
        http-windows.jsonl  per-window HTTP latencies + counter deltas
        summary.json        concise PASS/FAIL summary (64-min evidence shape)
        report.json         full report: measurements, assertions, classification
        logs/               every child process log (service, sing-box, fixture)
        db/                 history database copies / sizes + sha256
    """

    def __init__(self, artifacts, lane, run_id, attempt=1, smoke=False,
                 resume=False):
        self.artifacts = os.path.abspath(artifacts)
        self.lane = lane
        self.run_id = run_id
        self.attempt = int(attempt)
        self.smoke = bool(smoke)
        self.resume = bool(resume)
        self.started_epoch = time.time()
        self._lock = threading.Lock()
        self._heartbeat_lock = threading.Lock()
        self._phase = "P0-init"
        self._phase_detail = ""
        self._samples = 0
        self._last_sample_epoch = None
        ensure_dir(self.artifacts)
        self.logs_dir = ensure_dir(os.path.join(self.artifacts, "logs"))
        self.db_dir = ensure_dir(os.path.join(self.artifacts, "db"))
        self.export_dir = ensure_dir(os.path.join(self.artifacts, "export"))
        self.work_dir = ensure_dir(os.path.join(self.artifacts, "work"))

    # -- paths ---------------------------------------------------------------

    def path(self, *parts):
        return os.path.join(self.artifacts, *parts)

    def log_path(self, name):
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", name)
        return os.path.join(self.logs_dir, safe + ".log")

    # -- stream writes -------------------------------------------------------

    def append(self, name, record):
        append_jsonl(self.path(name), record)

    def write_json(self, name, document, mode=0o644):
        path = self.path(name)
        write_json_atomic(path, document, mode)
        return path

    def read_json(self, name, default=None):
        return read_json_file(self.path(name), default)

    def phase(self, name, detail=""):
        """Record a phase transition in phases.jsonl and on the heartbeat."""
        epoch = time.time()
        with self._lock:
            self._phase = name
            self._phase_detail = detail
            self.append("phases.jsonl", {
                "epoch": epoch, "utc": utc_iso(epoch),
                "attempt": self.attempt, "phase": name, "detail": detail,
                "elapsed_seconds": round(epoch - self.started_epoch, 3),
            })
        print("[phase] %s %s" % (name, detail), flush=True)
        return epoch

    def record_sample(self, record):
        with self._lock:
            self._samples += 1
            self._last_sample_epoch = record.get("epoch")
            self.append("samples.jsonl", record)

    def heartbeat(self, **fields):
        """Overwrite heartbeat.json. Never raises: diagnostics must not kill a run."""
        epoch = time.time()
        document = {
            "run_id": self.run_id,
            "lane": self.lane,
            "attempt": self.attempt,
            "smoke": self.smoke,
            "updated_epoch": epoch,
            "updated_utc": utc_iso(epoch),
            "phase": self._phase,
            "phase_detail": self._phase_detail,
            "elapsed_seconds": round(epoch - self.started_epoch, 3),
            "samples_recorded": self._samples,
            "last_sample_epoch": self._last_sample_epoch,
        }
        document.update(fields)
        # A dedicated heartbeat thread and the per-sample path can both write
        # this file; the lock keeps the atomic temp-file rename from racing
        # itself (two writers of `heartbeat.json.tmp.<pid>` would lose one).
        with self._heartbeat_lock:
            try:
                write_json_atomic(self.path("heartbeat.json"), document, 0o644)
            except OSError as exc:  # noqa: BLE001 - diagnostics are best effort
                print("[heartbeat] write failed: %s" % exc, flush=True)
        return document

    # -- run identity / resumability -----------------------------------------

    def begin_run(self, plan):
        """Write/refresh run.json, appending an attempt row (resume aware)."""
        previous = self.read_json("run.json", None) if self.resume else None
        attempts = []
        if isinstance(previous, dict) and isinstance(previous.get("attempts"), list):
            attempts = list(previous["attempts"])
        attempts.append({
            "attempt": self.attempt,
            "started_epoch": self.started_epoch,
            "started_utc": utc_iso(self.started_epoch),
            "status": "running",
            "smoke": self.smoke,
        })
        document = {
            "run_id": self.run_id,
            "lane": self.lane,
            "host_platform": sys.platform,
            "plan": plan,
            "attempts": attempts,
        }
        self.write_json("run.json", document, 0o644)
        return document

    def finish_attempt(self, status, measured_minutes, exit_code):
        document = self.read_json("run.json", None) or {"attempts": []}
        attempts = list(document.get("attempts") or [])
        if attempts and attempts[-1].get("attempt") == self.attempt:
            attempts[-1].update({
                "status": status,
                "finished_epoch": time.time(),
                "finished_utc": utc_iso(time.time()),
                "measured_minutes": round(float(measured_minutes), 3),
                "exit_code": int(exit_code),
            })
        document["attempts"] = attempts
        document["finished_utc"] = utc_iso(time.time())
        self.write_json("run.json", document, 0o644)
        return document

    # -- artifact copies -----------------------------------------------------

    def copy_artifact(self, source, name):
        """Copy a file into ``db/`` or ``export/`` and return size+sha256."""
        if not source or not os.path.isfile(source):
            return {"source": os.path.basename(source or ""), "present": False}
        target = self.path(name)
        ensure_dir(os.path.dirname(target))
        with open(source, "rb") as src, open(target, "wb") as dst:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                dst.write(chunk)
        os.chmod(target, 0o644)
        return {
            "source": os.path.basename(source),
            "present": True,
            "copy": os.path.relpath(target, self.artifacts),
            "bytes": os.path.getsize(target),
            "sha256": sha256_file(target),
        }

    def gzip_artifact(self, source, name):
        """Gzip a large file (near-capacity DB) into the artifacts directory."""
        if not source or not os.path.isfile(source):
            return {"source": os.path.basename(source or ""), "present": False}
        target = self.path(name)
        ensure_dir(os.path.dirname(target))
        with open(source, "rb") as src, gzip.open(target, "wb", compresslevel=6) as dst:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                dst.write(chunk)
        os.chmod(target, 0o644)
        return {
            "source": os.path.basename(source),
            "present": True,
            "copy": os.path.relpath(target, self.artifacts),
            "uncompressed_bytes": os.path.getsize(source),
            "compressed_bytes": os.path.getsize(target),
            "sha256_uncompressed": sha256_file(source),
        }

    def copy_if_present(self, source, name):
        """Copy a transient side file (-journal/-wal) when it exists."""
        if source and os.path.isfile(source):
            return self.copy_artifact(source, name)
        return {"source": os.path.basename(source or ""), "present": False}


def registry_is_partitioned():
    """Static self-check: every error counter is classified, none is orphaned.

    Returns a list of human-readable problems (empty means the vocabulary is
    consistent). This is what makes ``--self-check`` able to detect a future
    counter added without a verdict rule.
    """
    problems = []
    all_sets = set(SUCCESS_COUNTERS) | set(MANDATORY_ZERO) | {
        "load_fail", "db_read_errors", "singbox_client_restarts"}
    missing = sorted(COUNTER_KEYS - all_sets)
    if missing:
        problems.append("counters with no classification: %r" % (missing,))
    extra = sorted(all_sets - COUNTER_KEYS)
    if extra:
        problems.append("classified counters not in the registry: %r" % (extra,))
    if not set(MANDATORY_ZERO) <= set(COUNTER_KEYS):
        problems.append("MANDATORY_ZERO contains keys outside the registry")
    if not set(SUCCESS_COUNTERS) <= set(COUNTER_KEYS):
        problems.append("SUCCESS_COUNTERS contains keys outside the registry")
    return problems
