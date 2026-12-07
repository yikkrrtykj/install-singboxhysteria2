#!/usr/bin/env python3
"""UM-G2-B Checkpoint D -- ACTIVE data-plane soak driver.

What this lane is for
---------------------
The accepted 64-minute experiment (``docs/um/um-127/25-um-g2b-b2-checkpoint.md``
section 11, evidence ``docs/um/um-127/conformance/g2b-b2-soak/``) soaked the
service/HTTP plane only: its collector was DARK because that host had no
sing-box ``service.api``. Its own summary says so in ``summary.json``::

    "scope": "service/HTTP plane; collector DARK (no sing-box service.api):
              snapshots are STALE"

This driver runs the FORMAL Go service (``um-monitor-service``) against a REAL
collector and REAL load for >= 60 minutes, which is the part that run did not
cover:

  * REAL collector: the pinned official sing-box 1.14.5 release
    (``um/deploy/lab/um_lt_lab_lib.py:57-69``, SHA-256 verified) built with the
    official loopback ``services[].type=api`` endpoint
    (``build_singbox_server_config``, same file lines 680-687). The service's
    collector subscribes to it over gRPC-Web on
    ``/daemon.StartedService/SubscribeConnections``
    (``um/internal/monitorcore/wire/grpcweb.go:49``). There is no DARK collector
    and no synthetic service.api stand-in in this lane.
  * REAL traffic: two real sing-box clients (Reality/XTLS and Hysteria2/QUIC)
    expose loopback socks inbounds; curl opens and closes REAL proxy connections
    continuously; a second worker keeps long connections open so the active
    gauge is exercised.
  * REAL service planes: history writes (SQLite), the restricted traffic-export
    writer, the incident scanner, concurrent HTTP readers, an SSE reader, and
    auth churn.

What it records, once per minute (see ``collect_sample`` and the report helpers
for the exact sources)
------------------------
  * process CPU utime/stime deltas, RSS (+VmHWM), FD count, OS thread count
    (``g2b_soak/procmetrics.py``; see the goroutine limitation stated there and
    in ``report.blockers``);
  * collector/broker event counts: ``batch_count``, ``active_connections``,
    ``recently_closed``, skipped/duplicate/identity/abandoned counters from the
    real ``GET /api/v1/snapshot`` document (the tracker projection,
    ``um/internal/monitorcore/tracker/tracker.go:729-739``), plus the REAL
    connection attempts/successes/failures counted by the load generator;
  * HTTP window latencies per route (login/session/snapshot/incidents/timeline),
    the same convention as ``http-windows.jsonl`` in the 64-minute evidence;
  * history DB growth: ``history.sqlite3`` size, ``-journal``/``-wal`` sizes and
    row counts of the prune-relevant tables, read read-only every minute;
  * the restricted export: contract-validated sequence, freshness and per-inbound
    observed bytes (``lab.validate_export_file``);
  * the incident pipeline: ``incident_runtime`` from
    ``GET /api/v1/diagnostics/timeline`` (``surface_timeline.go:43``);
  * every error counter in one closed registry, classified into expected /
    unexpected buckets (``g2b_soak/evidence.py``); the run PASSes only with ZERO
    unexpected/unclassified errors.

Known product defect this lane RECORDS (it is a Go change, so it is a documented
blocker rather than a fix in this lane)
----------------------------------------------------------------------------
On the formal Go service, ``GET /api/v1/snapshot`` currently returns the internal
``pyval.Value`` struct (JSON keys ``Kind``/``O``/``S``/``A``/``B``/``F``/``I``)
instead of the tracker document: ``monitorweb.writeJSON`` uses ``json.Marshal``
and ``pyval.Value`` has no ``MarshalJSON`` method. The same document IS encoded
correctly in the broker's SSE frames. This lane therefore
  * counts the route as served (200) and measures its latency,
  * detects the struct dump explicitly (``pyval-struct-internals``),
  * reads the tracker document from the newest ``/api/v1/stream`` frame, and
  * records the defect in ``report.findings`` and ``report.blockers`` with the
    Go change that fixes it -- never silently, and never as a fabricated
    data-plane number.
The data-plane measurements therefore remain real; the dashboard read route is
reported as broken rather than pretended healthy.

``--smoke 2`` runs a 2-minute wiring check with the same stack and the same
assertions at smoke thresholds. ``--lane comparison`` is the second lane: the
same load against the Python ``monitor-v2`` runtime and the Go service, plus the
near-capacity history DB test (see ``run_comparison``).

Isolation and safety
--------------------
Loopback only, synthetic credentials, pinned SHA-256 sing-box download only, no
production host, no paid resource, no repository secret. This lane never derives
credentials from the environment and never prints a credential value.

Exit codes: 0 PASS, 1 FAIL, 2 usage/precondition error, 3 SKIP. SKIP is only
possible when ``G2B_SOAK_ALLOW_SKIP=1`` is explicitly set; the workflow never
sets it and its refusal step also fails on a SKIP verdict, so a missing
precondition can never look green.

Resumability and diagnosis
--------------------------
``heartbeat.json`` is refreshed by a daemon every 10 s (and by the per-sample
path), so a killed run still records the phase and how far it got.
``phases.jsonl`` is one object per phase transition, and every child process log
lands under ``logs/``. ``--resume`` reuses an existing artifact directory: it
appends ANOTHER attempt row to ``run.json`` and never deletes prior evidence, so
a second invocation can be compared with the first. The duration gate applies to
the CURRENT attempt -- a resumed run must itself reach ``--minutes`` again,
because concatenating two partial loads would claim a continuous measurement this
driver did not observe.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
UM_DIR = os.path.join(REPO_ROOT, "um")
MONITOR_DIR = os.path.join(REPO_ROOT, "monitor-v2")
MONITOR_WEBAPP = os.path.join(MONITOR_DIR, "webapp.py")
WORKFLOW_PATH = os.path.join(REPO_ROOT, ".github", "workflows",
                             "um-g2b-active-soak.yml")
SERVICE_PACKAGE = "./cmd/um-monitor-service"
SERVICE_BIN_NAME = "um-monitor-service"
LAUNCH_TAG = "g2b-checkpoint-d"
SYNTHETIC_PASSWORD = "g2b-checkpoint-d-soak-password-2026"

if HERE not in sys.path:
    sys.path.insert(0, HERE)
if MONITOR_DIR not in sys.path:
    sys.path.insert(0, MONITOR_DIR)

import um_lt_lab_lib as lab  # noqa: E402
from g2b_soak import capacity, evidence, loadgen, procmetrics  # noqa: E402

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_PRECONDITION = 2
EXIT_SKIP = 3

EXPORT_INBOUNDS = tuple(lab.EXPECTED_TAGS)
GO_EXPORT_INBOUND_ARGS = [("%s:%s" % pair) for pair in EXPORT_INBOUNDS]

# Comparison-lane phase labels. The names say which runtime produced the numbers,
# so a reader never has to guess whether "cpu" is Python or Go.
RUNTIME_PYTHON = "monitor-v2 (python)"
RUNTIME_GO = "um-monitor-service (go)"

# Sample cadence: the accepted evidence convention is one process sample per
# minute and one HTTP window per minute. The smoke mode samples every 10 s so a
# 2-minute wiring check still produces a series rather than two points.
SAMPLE_SECONDS = 60.0
SMOKE_SAMPLE_SECONDS = 10.0
COMPARISON_SAMPLE_SECONDS = 20.0


class PreconditionError(RuntimeError):
    """The lane cannot start on this host (exit 2, never a PASS)."""


class SoakFailure(AssertionError):
    """A measured property failed or the stack broke (exit 1)."""


class SkippedLane(RuntimeError):
    """Only reachable with G2B_SOAK_ALLOW_SKIP=1; never a PASS."""


class HeartbeatThread(object):
    """Tiny daemon that refreshes heartbeat.json while the driver is busy.

    The per-sample path also heartbeats, but a download, a long readiness wait or
    a wedged child could leave a minute without one. A 10-second heartbeat means
    a killed run still says which phase it was in and how far it got.
    """

    def __init__(self, evidence_store, interval=10.0):
        self.ev = evidence_store
        self.interval = float(interval)
        self._stop = threading.Event()
        self.thread = None

    def start(self):
        self.thread = threading.Thread(
            target=self._run, name="g2b-heartbeat", daemon=True)
        self.thread.start()
        return self

    def _run(self):
        while not self._stop.is_set():
            try:
                self.ev.heartbeat()
            except Exception:  # noqa: BLE001 - diagnostics must never kill a run
                pass
            self._stop.wait(self.interval)

    def stop(self):
        self._stop.set()
        if self.thread is not None:
            self.thread.join(timeout=10)


def log(message):
    print("[g2b-soak] %s" % message, flush=True)


def eprint(message):
    print("[g2b-soak] %s" % message, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def make_parser():
    parser = argparse.ArgumentParser(
        description="UM-G2-B Checkpoint D ACTIVE data-plane soak driver "
                    "(real sing-box collector + real load). Linux only.")
    parser.add_argument("--lane", default="soak", choices=("soak", "comparison"),
                        help="soak: the >=60 minute active data-plane soak; "
                             "comparison: Python-vs-Go shorter identical load "
                             "plus the near-capacity history test")
    parser.add_argument("--minutes", type=float, default=60.0,
                        help="soak duration in minutes (default 60)")
    parser.add_argument("--smoke", type=float, nargs="?", const=2.0, default=None,
                        help="fast wiring check; bare --smoke means 2 minutes, "
                             "--smoke N means N minutes. Never asserts the "
                             "60-minute gate.")
    parser.add_argument("--comparison-minutes", type=float, default=5.0,
                        help="load minutes per runtime in the comparison lane")
    parser.add_argument("--artifacts", default=None,
                        help="artifact directory (samples, logs, report)")
    parser.add_argument("--workdir", default=None,
                        help="scratch directory for binaries/configs/data dirs")
    parser.add_argument("--service-bin", default=None,
                        help="prebuilt um-monitor-service (else `go build`)")
    parser.add_argument("--singbox-bin", default=None,
                        help="prebuilt sing-box (else pinned SHA-256 download)")
    parser.add_argument("--python", default=sys.executable,
                        help="interpreter used for monitor-v2 and the real store")
    parser.add_argument("--churn-workers", type=int, default=3,
                        help="real proxy connection churn workers")
    parser.add_argument("--hold-workers", type=int, default=1,
                        help="long-lived real connection workers")
    parser.add_argument("--http-readers", type=int, default=2,
                        help="concurrent HTTP readers (>=2 for the soak)")
    parser.add_argument("--sse-readers", type=int, default=1,
                        help="concurrent SSE stream readers")
    parser.add_argument("--pace", type=float, default=0.5,
                        help="seconds between churn requests per worker")
    parser.add_argument("--capacity-fraction", type=float, default=0.875,
                        help="near-capacity DB size as a fraction of the frozen "
                             "64 MiB ceiling (must be < 1.0)")
    parser.add_argument("--capacity-iterations", type=int, default=20,
                        help="write operations timed at near capacity")
    parser.add_argument("--query-iterations", type=int, default=15,
                        help="reads timed per route at near capacity")
    parser.add_argument("--capacity-write-window", type=float, default=30.0,
                        help="seconds of live load used to measure DB write rate")
    parser.add_argument("--resume", action="store_true",
                        help="reuse an existing artifact directory; append a new "
                             "attempt instead of deleting prior evidence")
    parser.add_argument("--self-check", action="store_true",
                        help="static coherence checks only (no Linux, no network)")
    return parser


# ---------------------------------------------------------------------------
# Small process/OS helpers
# ---------------------------------------------------------------------------


def run_checked(command, timeout=120.0, cwd=None, env=None, description=""):
    result = lab.run_capture(command, timeout=timeout, cwd=cwd, env=env)
    if result.returncode != 0:
        tail = ((result.stderr or "") + (result.stdout or ""))[-3000:]
        raise PreconditionError(
            "%s failed (exit %s):\n%s" % (description or command[0],
                                          result.returncode, tail))
    return result


def head_sha():
    try:
        result = subprocess.run(
            ["git", "-C", REPO_ROOT, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=30, check=False)
        return (result.stdout or "").strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def environment_facts(args):
    uname = os.uname() if hasattr(os, "uname") else None
    python_version = "%d.%d.%d" % sys.version_info[:3]
    facts = {
        "platform": sys.platform,
        "kernel": ("%s %s %s" % (uname.sysname, uname.release, uname.version)
                   if uname else None),
        "machine": uname.machine if uname else None,
        "cpu_count": os.cpu_count(),
        "python": python_version,
        "python_executable": os.path.basename(args.python),
        "repo_head": head_sha(),
        "lane": args.lane,
        "monitor_v2_present": os.path.isfile(MONITOR_WEBAPP),
    }
    go = shutil.which("go")
    facts["go"] = None
    if go:
        result = lab.run_capture([go, "version"], timeout=60)
        facts["go"] = (result.stdout or "").strip() or None
    curl = shutil.which("curl")
    facts["curl"] = None
    if curl:
        result = lab.run_capture([curl, "--version"], timeout=30)
        facts["curl"] = ((result.stdout or "").splitlines() or [""])[0]
    try:
        facts["fd_soft_limit"] = os.sysconf("SC_OPEN_MAX")
    except (ValueError, OSError, AttributeError):
        facts["fd_soft_limit"] = None
    return facts


def preflight(args):
    """Refuse on a non-Linux host or a missing tool -- never SKIP."""
    if sys.platform != "linux":
        raise PreconditionError(
            "the active data-plane soak is a Linux qualification lane "
            "(/proc process sampling, real sing-box Linux release, real "
            "Reality/Hysteria2 loopback traffic). This host is %r. Logic can be "
            "validated with --self-check; the run itself must execute on the "
            "ubuntu-24.04 CI runner." % (sys.platform,))
    if not os.path.isdir("/proc/self"):
        raise PreconditionError("this host does not expose /proc; the per-minute "
                                "process sampler cannot run")
    if not shutil.which("curl"):
        raise PreconditionError("curl is required for the REAL proxy churn "
                                "(lab.run_curl_socks) but is not on PATH")
    if not os.path.isfile(MONITOR_WEBAPP):
        raise PreconditionError("monitor-v2/webapp.py is missing; the Python "
                                "runtime and the real history store are needed")
    try:
        os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError, AttributeError) as exc:
        raise PreconditionError("cannot read SC_CLK_TCK for CPU deltas: %s" % exc)
    skip_env = os.environ.get("G2B_SOAK_ALLOW_SKIP", "")
    if skip_env:
        raise SkippedLane(
            "G2B_SOAK_ALLOW_SKIP is set; a skipped lane is never a PASS and the "
            "workflow refuses a SKIP verdict. Unset it to run.")
    log("preflight: Linux + /proc + curl + monitor-v2 present")


def _chmod_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


# ---------------------------------------------------------------------------
# Binaries, credentials, configs, data directories
# ---------------------------------------------------------------------------


def _extract_pinned_singbox_310(workdir):
    """Python 3.10 fallback for the pinned-archive extraction step.

    ``lab.download_pinned_singbox`` passes ``filter="data"`` to
    ``tarfile.extract`` (PEP 706, Python 3.12+). CI installs Python 3.13, but the
    driver must stay importable/runnable on Python 3.10, so when the shared
    helper raises ``TypeError`` we only re-do the EXTRACTION here -- the download,
    the pinned URL and the SHA-256 verification are still the lab's own.
    """
    import tarfile

    archive_path = os.path.join(workdir, lab.PINNED_SINGBOX_ARCHIVE)
    if not (os.path.isfile(archive_path)
            and lab.sha256_file(archive_path) == lab.PINNED_SINGBOX_SHA256):
        raise PreconditionError(
            "the pinned sing-box archive is not present/verified at %s; the "
            "Python <3.12 extraction fallback cannot continue"
            % archive_path)
    extract_dir = lab.ensure_dir(os.path.join(workdir, "extracted"))
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            name = member.name
            if name.startswith("/") or ".." in name.split("/"):
                raise PreconditionError(
                    "pinned archive contains an unsafe path: %r" % name)
            if not (member.isfile() or member.isdir()):
                continue
            archive.extract(member, extract_dir)  # no `filter` on < 3.12
    for root, _dirs, files in os.walk(extract_dir):
        for filename in files:
            if filename == "sing-box":
                candidate = os.path.join(root, filename)
                os.chmod(candidate, 0o755)
                return candidate
    raise PreconditionError("pinned sing-box archive did not contain a binary")


def prepare_singbox(args, workdir):
    if args.singbox_bin:
        path = os.path.abspath(args.singbox_bin)
        if not os.path.isfile(path):
            raise PreconditionError("--singbox-bin points at a missing file: %s"
                                    % path)
        source = "provided (--singbox-bin)"
    else:
        log("downloading the pinned, SHA-256-verified sing-box release")
        download_dir = os.path.join(workdir, "singbox")
        try:
            path = lab.download_pinned_singbox(download_dir)
        except TypeError:
            # Only the 3.12+ tarfile `filter=` keyword can raise this on a
            # supported interpreter for this helper; the archive was already
            # downloaded and SHA-256 verified by the lab before extraction.
            log("lab extraction needs Python >=3.12; using the 3.10 fallback "
                "for the extraction step only (pinned SHA-256 still enforced)")
            path = _extract_pinned_singbox_310(download_dir)
        source = "pinned release download (SHA-256 verified)"
    version = lab.assert_singbox_version(path)
    info = {
        "path": path,
        "version": version,
        "sha256": evidence.sha256_file(path),
        "source": source,
        "pinned_version": lab.PINNED_SINGBOX_VERSION,
        "pinned_sha256_archive": lab.PINNED_SINGBOX_SHA256,
    }
    log("sing-box %s sha256=%s (%s)" % (version, info["sha256"][:16], source))
    return info


def prepare_service_binary(args, workdir):
    if args.service_bin:
        path = os.path.abspath(args.service_bin)
        if not os.path.isfile(path):
            raise PreconditionError("--service-bin points at a missing file: %s"
                                    % path)
        source = "provided (--service-bin)"
    else:
        go = shutil.which("go")
        if not go:
            raise PreconditionError(
                "go is not on PATH and no --service-bin was supplied; the lane "
                "must build the FORMAL service from um/cmd/um-monitor-service")
        bin_dir = _chmod_dir(os.path.join(workdir, "bin"))
        path = os.path.join(bin_dir, SERVICE_BIN_NAME)
        log("building the formal service: go build %s" % SERVICE_PACKAGE)
        env = dict(os.environ)
        env.setdefault("CGO_ENABLED", "0")
        run_checked([go, "build", "-trimpath", "-o", path, SERVICE_PACKAGE],
                    timeout=600, cwd=UM_DIR, env=env,
                    description="go build %s" % SERVICE_PACKAGE)
        source = "built from um/cmd/um-monitor-service"
    info = {"path": path, "sha256": evidence.sha256_file(path), "source": source}
    log("service binary %s sha256=%s" % (os.path.basename(path),
                                         info["sha256"][:16]))
    return info


def build_credentials(workdir, singbox_bin):
    creds_dir = _chmod_dir(os.path.join(workdir, "credentials"))
    creds = lab.build_credentials(creds_dir, singbox_bin)
    secret_file = os.path.join(creds_dir, "service-api-secret.txt")
    lab.write_text(secret_file, creds.service_api_secret + "\n", 0o600)
    return creds, secret_file


def write_singbox_configs(workdir, singbox_bin, creds, ports):
    """Write the real sing-box configs, with a bounded log level.

    The shared builders are reused unchanged (they already enable the official
    ``services[].type=api`` endpoint and the real Reality/Hysteria2 inbounds).
    The ONLY adjustment here is the log level: a 60-minute real-connection run at
    level ``info`` would emit one line per connection, which inflates the
    uploaded artifact and adds pointless write amplification to the collector
    target. Warnings/errors are still captured.
    """
    raw = {
        "singbox-server": lab.build_singbox_server_config(creds, ports),
        "singbox-client-reality": lab.build_singbox_client_config(
            creds, ports, "reality"),
        "singbox-client-hysteria2": lab.build_singbox_client_config(
            creds, ports, "hysteria2"),
        "singbox-tls-target": lab.build_singbox_tls_target_config(
            creds, ports),
    }
    config_dir = _chmod_dir(os.path.join(workdir, "singbox-configs"))
    paths = {}
    for name, config in raw.items():
        config.setdefault("log", {})["level"] = (
            "error" if name == "singbox-tls-target" else "warn")
        path = os.path.join(config_dir, name + ".json")
        lab.write_json(path, config, 0o600)
        result = lab.singbox_check(singbox_bin, path)
        if result.returncode != 0:
            raise PreconditionError(
                "sing-box check failed for the generated %s config:\n%s"
                % (name, ((result.stderr or "") + (result.stdout or ""))[-3000:]))
        paths[name] = path
    log("generated synthetic credentials; all real sing-box configs validated "
        "with `sing-box check`")
    return paths


def prepare_monitor_auth(args, data_dir, workdir, name):
    """Create auth.json with the REAL Python oracle, exactly like CI does.

    ``monitor-v2 setup`` writes the credential store the Go service authenticates
    against (proved by the existing service qualification lane), so the soak is
    not using a hand-written auth file. The recovery key file stays in the
    scratch workdir and is never uploaded.
    """
    _chmod_dir(data_dir)
    recovery_out = os.path.join(workdir, "recovery-%s.txt" % re.sub(
        r"[^A-Za-z0-9._-]+", "-", name))
    command = lab.monitor_setup_command(
        args.python, MONITOR_WEBAPP, data_dir, SYNTHETIC_PASSWORD, recovery_out)
    result = lab.run_capture(command, timeout=180, cwd=MONITOR_DIR)
    if result.returncode != 0:
        raise PreconditionError(
            "monitor-v2 setup failed while creating the credential state:\n%s"
            % (((result.stdout or "") + (result.stderr or ""))[-3000:]))
    auth_path = os.path.join(data_dir, "auth.json")
    if not os.path.isfile(auth_path):
        raise PreconditionError("monitor-v2 setup did not write %s" % auth_path)
    os.chmod(auth_path, 0o600)
    return auth_path


# ---------------------------------------------------------------------------
# Real sing-box stack
# ---------------------------------------------------------------------------


class SingboxStack(object):
    """The REAL collector target plus the REAL proxy clients.

    Every process here is the pinned official sing-box binary: the server hosts
    the Reality and Hysteria2 inbounds and the official service.api the monitor
    collector subscribes to; the two clients are the real protocol clients whose
    socks inbounds curl drives.
    """

    START_ORDER = ("singbox-tls-target", "singbox-server",
                   "singbox-client-reality", "singbox-client-hysteria2")

    def __init__(self, workdir, singbox_info, config_paths, ports, ev):
        self.workdir = workdir
        self.singbox_path = singbox_info["path"]
        self.config_paths = config_paths
        self.ports = ports
        self.ev = ev
        self.processes = {}
        self.payload = None
        self.commands = {
            name: [self.singbox_path, "run", "-c", config_paths[name]]
            for name in self.START_ORDER
        }

    # -- lifecycle -----------------------------------------------------------

    def start(self):
        self.payload = lab.PayloadServer(self.ports.http_fixture).start()
        for name in self.START_ORDER:
            self._spawn(name)
        if not lab.wait_port("127.0.0.1", self.ports.handshake_tls, timeout=30):
            raise SoakFailure("the real TLS camouflage target did not start\n%s"
                              % self._tail("singbox-tls-target"))
        if not lab.wait_port("127.0.0.1", self.ports.reality_tcp, timeout=30):
            raise SoakFailure("the real Reality inbound did not start\n%s"
                              % self._tail("singbox-server"))
        if not lab.wait_port("127.0.0.1", self.ports.service_api, timeout=30):
            raise SoakFailure("the official sing-box service.api did not start\n%s"
                              % self._tail("singbox-server"))
        for name, port in (("singbox-client-reality", self.ports.socks_reality),
                           ("singbox-client-hysteria2",
                            self.ports.socks_hysteria2)):
            if not lab.wait_port("127.0.0.1", port, timeout=30):
                raise SoakFailure("real sing-box client %s did not expose its "
                                  "socks inbound\n%s" % (name, self._tail(name)))
        log("real protocol stack up: Reality tcp/%d, Hysteria2 udp/%d, official "
            "service.api tcp/%d, TLS target tcp/%d"
            % (self.ports.reality_tcp, self.ports.hysteria2_udp,
               self.ports.service_api, self.ports.handshake_tls))

    def _spawn(self, name):
        process = lab.ManagedProcess(
            name, self.commands[name], self.ev.log_path(name))
        process.start()
        self.processes[name] = process
        return process

    def _tail(self, name, max_bytes=4000):
        process = self.processes.get(name)
        return process.log_tail(max_bytes) if process else ""

    def api_url(self):
        return "http://127.0.0.1:%d" % self.ports.service_api

    def alive(self, name):
        process = self.processes.get(name)
        return bool(process and process.alive())

    def log_paths(self):
        return [self.ev.log_path(name) for name in self.START_ORDER]

    # -- supervision ---------------------------------------------------------

    def supervise(self, counters):
        """Restart a dead real CLIENT (bounded); a dead server fails the run."""
        if not self.alive("singbox-tls-target"):
            counters.incr("singbox_server_restarts")
            raise SoakFailure("the real TLS camouflage target died\n%s"
                              % self._tail("singbox-tls-target"))
        if not self.alive("singbox-server"):
            counters.incr("singbox_server_restarts")
            raise SoakFailure("the real sing-box SERVER died; the collector "
                              "target is gone\n%s" % self._tail("singbox-server"))
        for name, port in (("singbox-client-reality", self.ports.socks_reality),
                           ("singbox-client-hysteria2",
                            self.ports.socks_hysteria2)):
            if self.alive(name):
                continue
            restarts = counters.snapshot()["singbox_client_restarts"]
            if restarts >= evidence.MAX_CLIENT_RESTARTS:
                counters.incr("singbox_client_restarts")
                raise SoakFailure(
                    "real sing-box client %s died more than %d times\n%s"
                    % (name, evidence.MAX_CLIENT_RESTARTS, self._tail(name)))
            counters.incr("singbox_client_restarts")
            log("restarting real sing-box client %s (%d/%d)"
                % (name, restarts + 1, evidence.MAX_CLIENT_RESTARTS))
            self._spawn(name)
            if not lab.wait_port("127.0.0.1", port, timeout=30):
                counters.incr("singbox_server_restarts")
                raise SoakFailure("real sing-box client %s did not come back\n%s"
                                  % (name, self._tail(name)))

    def stop(self):
        for name in reversed(list(self.processes)):
            process = self.processes.get(name)
            if process is not None:
                try:
                    process.terminate(timeout=10)
                except OSError:
                    pass
        if self.payload is not None:
            try:
                self.payload.stop()
            except Exception:  # noqa: BLE001 - fixture teardown is best effort
                pass
        self.processes = {}


# ---------------------------------------------------------------------------
# Monitor runtime (Go service or Python monitor-v2)
# ---------------------------------------------------------------------------


class MonitorRuntime(object):
    """One monitor process under load, with /proc sampling and HTTP readiness."""

    def __init__(self, name, command, base_url, data_dir, history_db,
                 export_path, health_file, ev, env=None):
        self.name = name
        self.command = list(command)
        self.base_url = base_url.rstrip("/")
        self.data_dir = data_dir
        self.history_db = history_db
        self.export_path = export_path
        self.health_file = health_file
        self.ev = ev
        self.env = env
        self.process = None
        self.pid = None
        self.sampler = None
        self.http = None

    # -- lifecycle -----------------------------------------------------------

    def start(self):
        self.process = lab.ManagedProcess(
            self.name, self.command, self.ev.log_path(self.name), env=self.env)
        self.process.start()
        self.pid = self.process.process.pid
        self.sampler = procmetrics.ProcessSampler(self.pid, self.name)
        log("%s started pid=%d" % (self.name, self.pid))
        return self

    def alive(self):
        return bool(self.process and self.process.alive())

    def returncode(self):
        return self.process.returncode() if self.process else None

    def log_tail(self, max_bytes=6000):
        return self.process.log_tail(max_bytes) if self.process else ""

    def wait_http_ready(self, timeout=180.0):
        """Wait for the real HTTP surface: session, login and a live snapshot."""
        self.http = lab.HttpClient()
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            if not self.alive():
                raise SoakFailure(
                    "%s exited before answering HTTP (rc=%s)\n%s"
                    % (self.name, self.returncode(), self.log_tail()))
            try:
                status, _document = self.http.get_json(self.base_url + "/api/v1/session")
            except Exception as exc:  # noqa: BLE001 - readiness polling
                last = repr(exc)
                status = None
            if status == 200:
                break
            time.sleep(0.25)
        else:
            raise SoakFailure("%s did not answer /api/v1/session within %.0fs "
                              "(last=%r)\n%s"
                              % (self.name, timeout, last, self.log_tail()))
        status, document = self.http.post_json(
            self.base_url + "/api/v1/login", {"password": SYNTHETIC_PASSWORD})
        if status != 200:
            raise SoakFailure("%s refused login during readiness: status=%s "
                              "body=%r\n%s" % (self.name, status, document,
                                               self.log_tail()))
        snapshot = None
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not self.alive():
                raise SoakFailure("%s exited while waiting for its first "
                                  "snapshot (rc=%s)\n%s"
                                  % (self.name, self.returncode(),
                                     self.log_tail()))
            status, snapshot = self.http.get_json(self.base_url + "/api/v1/snapshot")
            if status == 200 and isinstance(snapshot, dict):
                log("%s HTTP ready; snapshot keys=%d"
                    % (self.name, len(snapshot)))
                return snapshot
            time.sleep(0.25)
        raise SoakFailure("%s never produced a snapshot within %.0fs\n%s"
                          % (self.name, timeout, self.log_tail()))

    def wait_collector(self, timeout=180.0, fallback_provider=None):
        """Wait until the REAL collector has consumed events from sing-box.

        The service-side counter source is normally ``GET /api/v1/snapshot``. If
        that route's JSON body is not the tracker document (the Go service
        currently marshals the internal ``pyval.Value`` struct instead of the
        encoded document -- recorded as a blocker), the newest SSE frame document
        is used instead: it is the same published projection, encoded correctly.
        """
        deadline = time.time() + timeout
        last = None
        last_source = None
        while time.time() < deadline:
            if not self.alive():
                raise SoakFailure("%s died while waiting for collector data "
                                  "(rc=%s)\n%s"
                                  % (self.name, self.returncode(),
                                     self.log_tail()))
            status, snapshot = self.http.get_json(self.base_url + "/api/v1/snapshot")
            summary = {"present": False}
            source = None
            if status == 200 and is_snapshot_document(snapshot):
                last = snapshot
                summary = snapshot_summary(snapshot)
                source = "http"
            else:
                fallback = fallback_provider() if fallback_provider else None
                if is_snapshot_document(fallback):
                    last = fallback
                    summary = snapshot_summary(fallback)
                    source = "sse-frame"
            last_source = source or last_source
            if (source is not None
                    and summary.get("last_success_at")
                    and summary.get("stale") is False
                    and (summary.get("batch_count") or 0) > 0):
                log("%s collector is consuming REAL sing-box events "
                    "(batch_count=%s, source=%s)"
                    % (self.name, summary.get("batch_count"), source))
                summary["source"] = source
                return summary
            time.sleep(1.0)
        raise SoakFailure(
            "%s did not consume a REAL sing-box event within %.0fs; the collector "
            "is not active (last snapshot=%r source=%r)\n%s"
            % (self.name, timeout,
               snapshot_summary(last) if isinstance(last, dict) else last,
               last_source, self.log_tail()))

    def stop(self, timeout=30.0):
        """SIGTERM the runtime and return its exit code (graceful for Go)."""
        if self.process is None or self.process.process is None:
            return None
        process = self.process.process
        if process.poll() is not None:
            self.process._close_log()
            return process.returncode
        try:
            process.terminate()
        except OSError:
            pass
        deadline = time.time() + timeout
        while time.time() < deadline and process.poll() is None:
            time.sleep(0.1)
        if process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                pass
        self.process._close_log()
        return process.returncode


# ---------------------------------------------------------------------------
# Command builders
# ---------------------------------------------------------------------------


def go_service_command(args, service_info, data_dir, port, api_url,
                       secret_file, export_path, health_file):
    return [
        service_info["path"],
        "--data-dir", data_dir,
        "--listen", "127.0.0.1",
        "--port", str(port),
        "--url", api_url,
        "--secret-file", secret_file,
        "--poll", "1.0",
        "--interval", "2.0",
        "--closed-ttl", "600.0",
        "--traffic-export-file", export_path,
        "--journal-exchange-dir", "",
        "--management-socket", "",
        "--health-file", health_file,
        "--monitor-version", LAUNCH_TAG + "-go",
        "--verbose",
    ] + [
        item for pair in GO_EXPORT_INBOUND_ARGS
        for item in ("--traffic-export-inbound", pair)
    ]


def python_service_command(args, data_dir, port, api_port, secret_file,
                           export_path, health_file):
    return lab.monitor_serve_command(
        args.python, MONITOR_WEBAPP, data_dir, port, api_port, secret_file,
        1.0, 2.0, 600.0, export_path, EXPORT_INBOUNDS, health_file)


# ---------------------------------------------------------------------------
# Per-sample data collection
# ---------------------------------------------------------------------------


def _parse_iso_epoch(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.timestamp()


def snapshot_summary(document):
    """The tracker/collector fields this lane records from a snapshot document.

    The top-level keys come from the tracker projection
    (``tracker/tracker.go:729-739``) plus the collector health fields added in
    ``collector/collector.go:301-314`` -- both runtimes expose the same names.
    """
    if not isinstance(document, dict):
        return {"present": False}
    devices = document.get("devices")
    connections = document.get("connections")
    return {
        "present": True,
        "batch_count": document.get("batch_count"),
        "skipped_events": document.get("skipped_events"),
        "duplicate_events": document.get("duplicate_events"),
        "identity_conflicts": document.get("identity_conflicts"),
        "abandoned_on_reset": document.get("abandoned_on_reset"),
        "active_connections": document.get("active_connections"),
        "recently_closed": document.get("recently_closed"),
        "connection_rows": len(connections) if isinstance(connections, list) else None,
        "devices": len(devices) if isinstance(devices, dict) else None,
        "stale": document.get("stale"),
        "last_error": document.get("last_error"),
        "last_success_at": document.get("last_success_at"),
        "generated_at": document.get("generated_at"),
    }


def is_snapshot_document(document):
    """True when a JSON body is the broker's tracker DOCUMENT (not a struct dump)."""
    if not isinstance(document, dict):
        return False
    return ("batch_count" in document and "active_connections" in document
            and "devices" in document)


def is_pyval_struct_dump(document):
    """True when the body looks like Go's ``pyval.Value`` struct internals.

    The formal service's ``monitorweb.writeJSON`` uses ``json.Marshal`` on the
    handler payload; the snapshot handler hands it a ``*pyval.Value``, which has
    no ``MarshalJSON`` method, so the route currently returns the struct fields
    (``Kind``/``O``/``S``/``A``/``B``/``F``/``I``) instead of the encoded
    document. This detector lets the lane say so precisely instead of silently
    measuring nothing.
    """
    if not isinstance(document, dict):
        return False
    return ({"Kind", "O", "S"} <= set(document)
            and "batch_count" not in document)


def snapshot_encoding_finding(fallback_count):
    """The blocker entry the driver records when the snapshot route is broken."""
    return {
        "id": "snapshot-route-returns-pyval-struct",
        "severity": "blocker",
        "owner": "Go service (um/internal/monitorcore/monitorweb + pyval)",
        "route": "GET /api/v1/snapshot",
        "observed": "the 200 body is the internal pyval.Value struct "
                    "(keys Kind/O/S/A/B/F/I) instead of the tracker document; "
                    "%d per-sample reads were needed from the SSE frame "
                    "documents instead" % int(fallback_count or 0),
        "impact": "the dashboard data plane receives no fields from this route; "
                  "this soak reads the same published projection from "
                  "/api/v1/stream frames, which ARE encoded correctly, so the "
                  "data-plane measurements remain real",
        "go_change_required":
            "add json.Marshaler to pyval.Value (delegate to pyval.Encode with "
            "the spaced/compact mode) or make monitorweb.writeJSON encode a "
            "*pyval.Value via pyval.Encode before writing; regression test: "
            "GET /api/v1/snapshot must contain batch_count/devices",
        "affects_verdict": False,
        "reason_not_fatal": "a read-route JSON defect is not a data-plane soak "
                            "failure; it is recorded as a blocker so it is not "
                            "mistaken for a passing dashboard read",
    }


def snapshot_route_encodings(records):
    encodings = set()
    for record in records or []:
        snapshot = (record.get("service") or {}).get("snapshot") or {}
        encoding = snapshot.get("route_encoding")
        if encoding:
            encodings.add(encoding)
    return sorted(encodings)


def timeline_summary(document):
    if not isinstance(document, dict):
        return {"present": False}
    history = document.get("history")
    incidents = document.get("incident_runtime")
    probes = document.get("probes")
    return {
        "present": True,
        "history": history if isinstance(history, dict) else None,
        "incident_runtime": incidents if isinstance(incidents, dict) else None,
        "probes": probes if isinstance(probes, dict) else None,
        "samples_returned": len(document.get("samples") or []),
        "truncated": document.get("truncated"),
    }


def health_file_summary(path):
    document = lab.try_read_json(path) if path else None
    if not isinstance(document, dict):
        return {"present": False}
    published = document.get("published_at")
    published_epoch = _parse_iso_epoch(published)
    return {
        "present": True,
        "schema_version": document.get("schema_version"),
        "collector_stale": document.get("collector_stale"),
        "consumer_alive": document.get("consumer_alive"),
        "snapshot_version": document.get("snapshot_version"),
        "published_at": published,
        "age_seconds": (round(time.time() - published_epoch, 3)
                        if published_epoch else None),
    }


class ServiceProbe(object):
    """Authenticated per-sample reader of the monitor's own status planes.

    Every call here is also a real HTTP request against the SAME surface the
    dashboard uses; the counter increments let the run report how many probes
    succeeded and that the privileged plane answered its documented 503.
    """

    def __init__(self, base_url, counters, fallback_provider=None):
        self.base_url = base_url.rstrip("/")
        self.counters = counters
        self.client = lab.HttpClient()
        self.logged_in = False
        self.fallback_provider = fallback_provider

    def login(self):
        status, _document, _elapsed = loadgen.login(
            self.client, self.base_url, SYNTHETIC_PASSWORD)
        if status == 200:
            self.counters.incr("login_ok")
            self.logged_in = True
            return True
        self.counters.incr("login_fail")
        return False

    def sample(self, fallback_provider=None):
        # The SSE frame document is the SAME published projection, encoded
        # correctly; it is used when the HTTP snapshot route returns the pyval
        # struct dump instead of the document (documented Go blocker).
        provider = fallback_provider or self.fallback_provider
        out = {}
        if not self.logged_in and not self.login():
            return {"authenticated": False}
        status, document, elapsed = loadgen.request_json(
            self.client, "GET", self.base_url + "/api/v1/session")
        # `/api/v1/session` is the ONE API route with no session gate (dispatch.go):
        # it answers 200 for an unauthenticated caller too, so its status can NOT
        # decide whether this sampler still holds a live session. The session it
        # reports is the identity probe's, and the gate that actually enforces the
        # session is any FamilyRead route.
        self.counters.incr("session_requests")
        out["session"] = {"status": status, "latency_ms": round(elapsed, 3)}
        status, document, elapsed = loadgen.request_json(
            self.client, "GET", self.base_url + "/api/v1/snapshot")
        if status == 401:
            # The session reached its deadline (the oracle's 15-minute inactivity
            # window, which a background read never renews) or was dropped. Re-login
            # and retry ONCE: the point of the soak is to measure the service under
            # sustained load, not to measure a sampler that quietly stopped reading
            # after 900 s and then reported the resulting 401s as service errors.
            self.logged_in = False
            reauthenticated = self.login()
            out["snapshot"] = {"status": 401, "reauthenticated": reauthenticated}
            if not reauthenticated:
                self.counters.incr("snapshot_requests")
                self.counters.incr("http_unexpected")
                return out
            status, document, elapsed = loadgen.request_json(
                self.client, "GET", self.base_url + "/api/v1/snapshot")
        self.counters.incr("snapshot_requests")
        encoding = "unknown"
        fields = {"present": False}
        if status == 200:
            self.counters.incr("snapshot_200")
            if is_snapshot_document(document):
                encoding = "dashboard-document"
                fields = snapshot_summary(document)
            elif is_pyval_struct_dump(document):
                encoding = "pyval-struct-internals"
                fallback = provider() if provider else None
                if is_snapshot_document(fallback):
                    self.counters.incr("snapshot_sse_fallbacks")
                    fields = snapshot_summary(fallback)
                    fields["source"] = "sse-frame"
        else:
            self.counters.incr("http_unexpected")
        out["snapshot"] = {"status": status, "latency_ms": round(elapsed, 3),
                           "route_encoding": encoding, "fields": fields}
        status, document, elapsed = loadgen.request_json(
            self.client, "GET",
            self.base_url + "/api/v1/diagnostics/timeline?limit=10")
        self.counters.incr("timeline_requests")
        out["timeline"] = {"status": status, "latency_ms": round(elapsed, 3),
                           "fields": timeline_summary(document)}
        if status == 200:
            self.counters.incr("timeline_200")
        elif status == 401:
            # Still unauthenticated after the snapshot re-login above. That is a
            # SESSION problem in this sampler, not a service error, so it must not
            # be laundered into `http_unexpected` and then reported as an
            # unclassified service failure.
            out["timeline"]["unauthenticated"] = True
            self.logged_in = False
        else:
            self.counters.incr("http_unexpected")
        status, document, elapsed = loadgen.request_json(
            self.client, "GET", self.base_url + "/api/v1/management/status")
        self.counters.incr("management_requests")
        if status == 503:
            self.counters.incr("management_503")
        elif status == 401:
            out["management"] = {"status": status, "unauthenticated": True,
                                 "latency_ms": round(elapsed, 3)}
            self.logged_in = False
            return out
        else:
            self.counters.incr("http_unexpected")
        out["management"] = {"status": status,
                             "expected_503_unmounted": status == 503,
                             "latency_ms": round(elapsed, 3)}
        return out


def collect_sample(ev, runtime, stack, controller, counters, previous_counters,
                   latency, probe, stack_sampler, elapsed_seconds,
                   warmup_seconds, sample_index):
    """One per-minute record. Writes samples.jsonl and http-windows.jsonl.

    ``latency`` is the LoadController's shared ``LatencyWindow``; closing it here
    is what produces the per-window per-route latency record (the same shape as
    the accepted 64-minute evidence). Returns ``(record, counters_total,
    window)``.
    """
    epoch = time.time()
    process = runtime.sampler.sample()
    stack_process = stack_sampler.sample() if stack_sampler else None
    fallback_provider = (
        controller.latest_service_snapshot if controller is not None else None)
    service = probe.sample(fallback_provider) if probe else {}
    snapshot = (service.get("snapshot") or {}).get("fields") or {}
    if (snapshot.get("stale") is True
            and elapsed_seconds > warmup_seconds):
        counters.incr("service_stale_samples")
    total = counters.snapshot()
    delta = counters.delta(previous_counters)
    window = latency.close()
    if not window:
        # The driver's own per-sample HTTP probe is an independent real-HTTP
        # latency source. The concurrent HTTP readers normally populate the
        # shared window, but if their samples land in a different window (or a
        # short smoke window closes before one arrives), the documented
        # per-route latency record must still be emitted rather than silently
        # empty: every route below was measured by a REAL request in this sample.
        synthetic = {}
        for route in ("session", "snapshot", "incidents", "timeline"):
            entry = (service or {}).get(route) or {}
            value = entry.get("latency_ms")
            if isinstance(value, (int, float)):
                synthetic[route] = evidence.latency_stats([float(value)])
        if synthetic:
            window = synthetic
    history_db = capacity.sqlite_metrics(runtime.history_db)
    if history_db.get("read_error"):
        counters.incr("db_read_errors")
    record = {
        "epoch": epoch,
        "utc": evidence.utc_iso(epoch),
        "attempt": ev.attempt,
        "runtime": runtime.name,
        "sample": sample_index,
        "elapsed_seconds": round(elapsed_seconds, 3),
        "process": process,
        "stack_process": stack_process,
        "service": service,
        "events": {
            "delta": delta,
            "total": total,
            # Explicit connection open/close counters. The generator side counts
            # REAL proxy connections (one curl process == one real connection to
            # the real sing-box inbound); the service side reports what the
            # collector/tracker actually consumed from the official service.api
            # stream (batch_count) and the live gauge it publishes.
            "connections_opened_generator": total.get("load_attempts"),
            "connections_closed_generator": (
                (total.get("load_ok") or 0) + (total.get("load_fail") or 0)),
            "connections_ok_generator": total.get("load_ok"),
            "connections_failed_generator": total.get("load_fail"),
            "service_batch_count": snapshot.get("batch_count"),
            "service_active_connections": snapshot.get("active_connections"),
            "service_recently_closed": snapshot.get("recently_closed"),
            "snapshots_served": total.get("snapshot_200"),
            "sse_frames": total.get("sse_frames"),
        },
        "db": {"history": history_db,
               "export": controller.export_state() if controller else {}},
        "health_file": health_file_summary(runtime.health_file),
        "children": {
            "singbox_server_alive": stack.alive("singbox-server") if stack else None,
            "singbox_client_reality_alive": (
                stack.alive("singbox-client-reality") if stack else None),
            "singbox_client_hysteria2_alive": (
                stack.alive("singbox-client-hysteria2") if stack else None),
        },
    }
    ev.record_sample(record)
    ev.append("http-windows.jsonl", {
        "epoch": epoch,
        "utc": evidence.utc_iso(epoch),
        "attempt": ev.attempt,
        "runtime": runtime.name,
        "window_seconds": round(elapsed_seconds, 3),
        "latencies": window,
        "counters_delta": delta,
        "counters_total": total,
    })
    ev.heartbeat(phase_elapsed_seconds=round(elapsed_seconds, 3),
                 last_service_alive=process.get("alive"),
                 last_snapshot_batch_count=snapshot.get("batch_count"),
                 last_load_attempts=total.get("load_attempts"),
                 last_sse_frames=total.get("sse_frames"))
    return record, total, window


def supervise_until(deadline, runtime, stack, counters, step=1.0):
    """Sleep until ``deadline``, supervising the runtime and the real stack."""
    while True:
        now = time.time()
        if now >= deadline:
            return
        if runtime is not None and not runtime.alive():
            counters.incr("service_restarts")
            raise SoakFailure("%s died while under load (rc=%s)\n%s"
                              % (runtime.name, runtime.returncode(),
                                 runtime.log_tail()))
        if stack is not None:
            stack.supervise(counters)
        time.sleep(min(step, max(0.0, deadline - now)))


# ---------------------------------------------------------------------------
# Report building helpers
# ---------------------------------------------------------------------------


def _series(records, getter):
    values = []
    for record in records:
        try:
            value = getter(record)
        except (KeyError, TypeError, AttributeError, IndexError):
            value = None
        if value is not None:
            values.append(value)
    return values


def _snapshot_field(record, name):
    fields = ((record.get("service") or {}).get("snapshot")
              or {}).get("fields")
    return (fields or {}).get(name)


def _incident_field(record, name):
    fields = ((record.get("service") or {}).get("timeline")
              or {}).get("fields")
    runtime = (fields or {}).get("incident_runtime")
    return (runtime or {}).get(name)


def _history_field(record, name):
    fields = ((record.get("service") or {}).get("timeline")
              or {}).get("fields")
    history = (fields or {}).get("history")
    return (history or {}).get(name)


def _db_row(record, table):
    return ((record.get("db") or {}).get("history") or {}).get(
        "rows", {}).get(table)


def http_latency_summary(windows):
    """Combine per-window route stats into one per-route summary.

    Accepts both the ``{"latencies": {...}}`` evidence shape and the raw
    ``{route: stats}`` shape returned by ``LatencyWindow.close()``: the
    comparison lane passes the raw frames, and keying only on ``latencies``
    silently produced null medians.
    """
    routes = {}
    for window in windows:
        if not isinstance(window, dict):
            continue
        latencies = window.get("latencies")
        if not isinstance(latencies, dict):
            latencies = window
        for route, stats in latencies.items():
            if not isinstance(stats, dict):
                continue
            entry = routes.setdefault(route, {
                "windows": 0, "median_of_medians_ms": None, "max_p95_ms": None,
                "max_ms": None, "total_samples": 0, "medians": [], "p95s": []})
            entry["windows"] += 1
            entry["total_samples"] += int(stats.get("count") or 0)
            if stats.get("median_ms") is not None:
                entry["medians"].append(stats["median_ms"])
            if stats.get("p95_ms") is not None:
                entry["p95s"].append(stats["p95_ms"])
            if stats.get("max_ms") is not None:
                entry["max_ms"] = max(entry["max_ms"] or 0.0, stats["max_ms"])
    for entry in routes.values():
        medians = entry.pop("medians")
        p95s = entry.pop("p95s")
        entry["median_of_medians_ms"] = (
            round(sorted(medians)[len(medians) // 2], 3) if medians else None)
        entry["max_p95_ms"] = round(max(p95s), 3) if p95s else None
    return routes


def aggregate_samples(records):
    """Process / data-plane aggregates over the per-minute records."""
    return {
        "rss_bytes": evidence.aggregate(
            _series(records, lambda r: (r.get("process") or {}).get("rss_bytes"))),
        "rss_peak_bytes": evidence.aggregate(
            _series(records,
                    lambda r: (r.get("process") or {}).get("rss_peak_bytes"))),
        "fds": evidence.aggregate(
            _series(records, lambda r: (r.get("process") or {}).get("fds"))),
        "threads": evidence.aggregate(
            _series(records, lambda r: (r.get("process") or {}).get("threads"))),
        "cpu_total_seconds": evidence.aggregate(
            _series(records,
                    lambda r: (r.get("process") or {}).get("cpu_total_seconds"))),
        "cpu_delta_seconds": evidence.aggregate(
            _series(records,
                    lambda r: (r.get("process") or {}).get("cpu_delta_seconds"))),
        "cpu_utime_seconds": evidence.aggregate(
            _series(records,
                    lambda r: (r.get("process") or {}).get("cpu_utime_seconds"))),
        "cpu_stime_seconds": evidence.aggregate(
            _series(records,
                    lambda r: (r.get("process") or {}).get("cpu_stime_seconds"))),
        "singbox_server_rss_bytes": evidence.aggregate(
            _series(records,
                    lambda r: (r.get("stack_process") or {}).get("rss_bytes"))),
        "singbox_server_cpu_total_seconds": evidence.aggregate(
            _series(records,
                    lambda r: (r.get("stack_process") or {}).get(
                        "cpu_total_seconds"))),
        "batch_count": evidence.aggregate(
            _series(records, lambda r: _snapshot_field(r, "batch_count"))),
        "active_connections": evidence.aggregate(
            _series(records, lambda r: _snapshot_field(r, "active_connections"))),
        "recently_closed": evidence.aggregate(
            _series(records, lambda r: _snapshot_field(r, "recently_closed"))),
        "service_alive_samples": sum(
            1 for record in records
            if (record.get("process") or {}).get("alive")),
    }


def aggregate_db(records):
    first = ((records[0].get("db") or {}).get("history") or {}) if records else {}
    last = ((records[-1].get("db") or {}).get("history") or {}) if records else {}
    growth = {}
    for table in sorted(set((first.get("rows") or {})) | set((last.get("rows") or {}))):
        before = (first.get("rows") or {}).get(table)
        after = (last.get("rows") or {}).get(table)
        growth[table] = {
            "first": before,
            "last": after,
            "delta": (after - before)
            if isinstance(before, int) and isinstance(after, int) else None,
        }
    return {
        "db_path": "history.sqlite3",
        "bytes_first": first.get("bytes"),
        "bytes_last": last.get("bytes"),
        "journal_bytes_last": last.get("journal_bytes"),
        "wal_bytes_last": last.get("wal_bytes"),
        "rows": growth,
    }


def aggregate_export(records, counters):
    # The final record is taken AFTER controller.stop(), so the export watcher
    # thread is already gone and that sample carries no export state at all
    # (db.export == {}). Reading states[-1] there reported monitor_stale=None and
    # failed the assertion against a writer that was demonstrably healthy. Keep
    # only the states that actually carry a reading.
    states = [state for state in
              _series(records, lambda r: (r.get("db") or {}).get("export"))
              if state]
    sequences = [state.get("sequence") for state in states
                 if isinstance(state.get("sequence"), int)]
    ages = [state.get("age_seconds") for state in states
            if state.get("age_seconds") is not None]
    inbounds = []
    for state in states:
        for row in state.get("inbounds") or []:
            if row not in inbounds:
                inbounds.append(row)
    return {
        "checks": counters.get("export_checks"),
        "valid": counters.get("export_valid"),
        "invalid": counters.get("export_invalid"),
        "sequence_first": sequences[0] if sequences else None,
        "sequence_last": sequences[-1] if sequences else None,
        "sequence_delta": (sequences[-1] - sequences[0])
        if len(sequences) >= 2 else None,
        "max_age_seconds": max(ages) if ages else None,
        "last_monitor_stale": states[-1].get("monitor_stale") if states else None,
        "inbounds": inbounds,
    }


def evaluate_soak_assertions(*, smoke, required_minutes, measured_minutes,
                             collector, counters, classification, aggregates,
                             db, export_summary, incidents, http_windows,
                             exit_code, load_ok_min, samples_count,
                             history_enabled, stack_alive):
    assertions = evidence.Assertions()
    assertions.check(
        "duration_observed",
        measured_minutes + 0.01 >= required_minutes,
        "measured %.2f min, required %.2f min" % (measured_minutes,
                                                  required_minutes))
    assertions.check(
        "real_collector_present",
        collector.get("kind") == "sing-box service.api"
        and collector.get("version") == lab.PINNED_SINGBOX_VERSION
        and collector.get("api_reachable") is True,
        "collector=%r version=%r api=%r"
        % (collector.get("kind"), collector.get("version"),
           collector.get("api_reachable")))
    assertions.check(
        "service_alive_in_every_sample",
        aggregates["service_alive_samples"] == samples_count,
        "alive_samples=%d of %d" % (aggregates["service_alive_samples"],
                                    samples_count))
    assertions.check(
        "collector_consumed_events",
        (aggregates["batch_count"]["last"] or 0) > 0,
        "batch_count last=%r" % (aggregates["batch_count"]["last"],))
    assertions.check(
        "real_proxy_churn",
        (counters.get("load_ok") or 0) >= load_ok_min,
        "successful real proxy requests=%d (min %d)"
        % (counters.get("load_ok") or 0, load_ok_min))
    assertions.check(
        "http_readers_active",
        (counters.get("snapshot_200") or 0) > 0
        and (counters.get("timeline_200") or 0) > 0,
        "snapshot_200=%d timeline_200=%d"
        % (counters.get("snapshot_200") or 0,
           counters.get("timeline_200") or 0))
    assertions.check(
        "sse_stream_active",
        (counters.get("sse_frames") or 0) > 0,
        "sse_frames=%d connects=%d"
        % (counters.get("sse_frames") or 0, counters.get("sse_connects") or 0))
    history_rows = db["rows"].get("timeline_samples") or {}
    required_history_rows = 1 if smoke else max(10, int(required_minutes * 6))
    assertions.check(
        "history_writes",
        (history_rows.get("delta") or 0) >= required_history_rows,
        "timeline_samples delta=%r (min %d); db bytes %r -> %r"
        % (history_rows.get("delta"), required_history_rows,
           db["bytes_first"], db["bytes_last"]))
    assertions.check(
        "history_enabled",
        bool(history_enabled),
        "GET /api/v1/diagnostics/timeline reported history.enabled")
    assertions.check(
        "export_writer_active",
        (export_summary.get("valid") or 0) > 0
        # A wiring smoke may see only two publications; the full soak must see
        # the sequence advance across the run.
        and ((export_summary.get("sequence_delta") or 0) >= (0 if smoke else 1))
        and (export_summary.get("max_age_seconds") or 999) <= 60.0
        and (export_summary.get("invalid") or 0) == 0
        # A fresh export document from a REAL-event soak must not carry the
        # stale flag: that is the externally visible proof that the collector was
        # consuming the real service.api stream, not a DARK collector. A short
        # wiring smoke may not have observed the field yet (the watcher samples
        # the file a bounded number of times); the full soak must see it false.
        and (export_summary.get("last_monitor_stale") is False or
             (smoke and export_summary.get("last_monitor_stale") is None)),
        "valid=%r sequence_delta=%r max_age=%r invalid=%r monitor_stale=%r"
        % (export_summary.get("valid"), export_summary.get("sequence_delta"),
           export_summary.get("max_age_seconds"),
           export_summary.get("invalid"),
           export_summary.get("last_monitor_stale")))
    assertions.check(
        "management_plane_documented_503",
        (counters.get("management_503") or 0) > 0,
        "management_503=%d (the soak starts with an empty --management-socket)"
        % (counters.get("management_503") or 0))
    assertions.check(
        "incident_pipeline_running",
        incidents.get("enabled") is True
        and incidents.get("running") is True
        and (incidents.get("cycles_delta") or 0) >= (1 if smoke else 5),
        "enabled=%r running=%r cycles_delta=%r"
        % (incidents.get("enabled"), incidents.get("running"),
           incidents.get("cycles_delta")))
    assertions.check(
        "http_windows_recorded",
        (len(http_windows) >= 1) or smoke,
        "http windows=%d" % len(http_windows))
    assertions.check(
        "collector_never_stale_after_warmup",
        (counters.get("service_stale_samples") or 0) == 0,
        "stale samples after warmup=%d"
        % (counters.get("service_stale_samples") or 0))
    assertions.check(
        "zero_unclassified_errors",
        int(classification.get("unclassified_total") or 0) == 0,
        "unexpected=%r" % (classification.get("unexpected"),))
    assertions.check(
        "loader_workers_clean",
        (counters.get("worker_errors") or 0) == 0,
        "worker_errors=%d" % (counters.get("worker_errors") or 0))
    assertions.check(
        "service_clean_shutdown",
        exit_code == 0,
        "um-monitor-service exit code=%r after SIGTERM" % (exit_code,))
    assertions.check(
        "real_stack_still_alive_at_end",
        stack_alive is True,
        "sing-box server alive at drain=%r" % (stack_alive,))
    return assertions


# ---------------------------------------------------------------------------
# The soak lane
# ---------------------------------------------------------------------------


def _resolve_artifacts(args):
    if args.artifacts:
        return os.path.abspath(args.artifacts)
    return os.path.abspath(os.path.join(REPO_ROOT, "g2b-active-soak-artifacts"))


def _resolve_workdir(args):
    if args.workdir:
        return _chmod_dir(os.path.abspath(args.workdir))
    return _chmod_dir(tempfile.mkdtemp(prefix="g2b-active-soak-work-"))


def _runtime_layouts(workdir, name):
    data_dir = _chmod_dir(os.path.join(workdir, "data-" + name))
    export_dir = _chmod_dir(os.path.join(workdir, "export-" + name))
    export_path = os.path.join(export_dir, "traffic.json")
    health_file = os.path.join(workdir, "health-%s.json" % name)
    return data_dir, export_path, health_file


def run_soak(args, ev, plan):
    smoke = args.smoke is not None
    required_minutes = float(args.smoke) if smoke else float(args.minutes)
    if required_minutes <= 0:
        raise PreconditionError("--minutes/--smoke must be positive")
    # A non-smoke run is the QUALIFICATION SOAK. Its whole claim is ">= 60
    # minutes"; taking the duration from an operator input without a floor let a
    # 5-minute dispatch produce verdict PASS under the >=60-minute job name. The
    # floor is enforced here so the artifact itself cannot represent a short run
    # as the qualification.
    if not smoke and required_minutes < 60.0:
        raise PreconditionError(
            "a non-smoke soak requires --minutes >= 60 (got %.2f); use "
            "--smoke N for a wiring check" % (required_minutes,))
    sample_seconds = SMOKE_SAMPLE_SECONDS if smoke else SAMPLE_SECONDS
    required_seconds = required_minutes * 60.0
    warmup_seconds = min(90.0, required_seconds / 4.0)
    workdir = _resolve_workdir(args)
    run_id = ev.run_id
    artifacts = ev.artifacts

    log("lane=soak smoke=%s required_minutes=%.2f workdir=%s artifacts=%s"
        % (smoke, required_minutes, workdir, artifacts))
    ev.phase("P0-preflight", "validating the Linux-only lane preconditions")
    preflight(args)
    ev.phase("P1-preflight", "Linux, /proc, curl, monitor-v2 verified")

    singbox_info = prepare_singbox(args, workdir)
    service_info = prepare_service_binary(args, workdir)
    creds, secret_file = build_credentials(workdir, singbox_info["path"])
    ports = lab.PortPlan.allocate()
    config_paths = write_singbox_configs(workdir, singbox_info["path"], creds,
                                         ports)
    stack = SingboxStack(workdir, singbox_info, config_paths, ports, ev)
    data_dir, export_path, health_file = _runtime_layouts(workdir, "go-soak")
    go_port = lab.free_port("tcp")
    service_command = go_service_command(
        args, service_info, data_dir, go_port, stack.api_url(), secret_file,
        export_path, health_file)
    prepare_monitor_auth(args, data_dir, workdir, "go-soak")
    ev.write_json("service-command.json", {
        "argv": [os.path.basename(service_command[0])] + service_command[1:],
        "note": "the token path is a scratch file under the workdir; the secret "
                "value is never recorded",
    }, 0o600)

    runtime = MonitorRuntime(
        "um-monitor-service", service_command, "http://127.0.0.1:%d" % go_port,
        data_dir, os.path.join(data_dir, "history.sqlite3"), export_path,
        health_file, ev)
    counters = loadgen.Counters()
    controller = None
    exit_code = None
    measured_minutes = 0.0
    records = []
    collector = {"kind": "sing-box service.api",
                 "version": singbox_info["version"],
                 "sha256": singbox_info["sha256"],
                 "api_url": stack.api_url(), "api_reachable": False,
                 "transport": "/daemon.StartedService/SubscribeConnections "
                              "(gRPC-Web)"}
    try:
        ev.phase("P2-singbox-up", "starting the real sing-box server+clients")
        stack.start()
        ev.phase("P3-service-up", "starting the formal service")
        runtime.start()
        runtime.wait_http_ready()
        probe = ServiceProbe(runtime.base_url, counters)
        probe.login()
        ev.phase("P4-load-start", "starting REAL churn, HTTP readers, SSE reader, "
                                  "auth churn and the export watcher")
        stack_sampler = procmetrics.ProcessSampler(
            stack.processes["singbox-server"].process.pid, "singbox-server")
        controller = loadgen.LoadController(
            runtime.base_url, SYNTHETIC_PASSWORD, ports.http_fixture,
            [ports.socks_reality, ports.socks_hysteria2],
            export_path=export_path,
            churn_workers=args.churn_workers, hold_workers=args.hold_workers,
            http_readers=args.http_readers, sse_readers=args.sse_readers,
            auth_churn=True, pace=args.pace, counters=counters).start()
        probe.fallback_provider = controller.latest_service_snapshot
        # The collector is only "reachable" once it has actually consumed a REAL
        # sing-box event; until then the subscription is an intention, not a fact.
        collector["consumed_events"] = runtime.wait_collector(
            timeout=240,
            fallback_provider=controller.latest_service_snapshot)
        collector["api_reachable"] = True
        ev.phase("P5-running", "collector active; measuring every %.0fs for "
                               "%.1f minutes" % (sample_seconds, required_minutes))
        load_started = time.time()
        sample_index = 0
        previous = counters.snapshot()
        http_windows = []
        while True:
            target_elapsed = min((sample_index + 1) * sample_seconds,
                                 required_seconds)
            supervise_until(load_started + target_elapsed, runtime, stack,
                            counters)
            elapsed = time.time() - load_started
            record, total, window = collect_sample(
                ev, runtime, stack, controller, counters, previous,
                controller.latency, probe, stack_sampler,
                elapsed, warmup_seconds, sample_index)
            records.append(record)
            if window:
                http_windows.append(window)
            previous = total
            sample_index += 1
            log("sample %d at %.1fs: load_ok=%s batch=%s sse=%s history_rows=%s"
                % (sample_index, elapsed, total.get("load_ok"),
                   (record.get("service", {}).get("snapshot", {})
                    .get("fields", {}) or {}).get("batch_count"),
                   total.get("sse_frames"),
                   _db_row(record, "timeline_samples")))
            if elapsed >= required_seconds:
                break
        measured_minutes = (time.time() - load_started) / 60.0
        ev.phase("P6-drain", "stopping load and taking the final sample")
        controller.stop()
        controller = None
        time.sleep(5.0)  # let the last publication/history write land
        final_record, total, final_window = collect_sample(
            ev, runtime, stack, None, counters, previous,
            loadgen.LatencyWindow(), probe, stack_sampler,
            time.time() - load_started, warmup_seconds, sample_index)
        records.append(final_record)
        if final_window:
            http_windows.append(final_window)
        stack_alive = stack.alive("singbox-server")
        ev.phase("P7-stop-service", "SIGTERM; the formal service must exit 0")
        exit_code = runtime.stop()
    finally:
        if controller is not None:
            try:
                controller.stop()
            except Exception:  # noqa: BLE001 - teardown is best effort
                pass
        if runtime.alive():
            try:
                runtime.stop()
            except Exception:  # noqa: BLE001
                pass
        # The real stack must be down before the log scan reads its tails and
        # before the driver exits: a leaked sing-box process would keep a port
        # bound and leave the artifact set describing a still-running system.
        try:
            stack.stop()
        except Exception:  # noqa: BLE001
            pass

    # -- evidence: DB copies, logs, sizes -----------------------------------
    ev.phase("P8-evidence", "copying DB/logs/exports and computing the verdict")
    db_copy = ev.copy_artifact(runtime.history_db, "db/history.sqlite3")
    db_journal = ev.copy_if_present(runtime.history_db + "-journal",
                                    "db/history.sqlite3-journal")
    db_wal = ev.copy_if_present(runtime.history_db + "-wal",
                                "db/history.sqlite3-wal")
    export_copy = ev.copy_artifact(export_path, "export/traffic.json")
    health_copy = ev.copy_artifact(health_file, "service-health.json")
    logs = [ev.log_path("um-monitor-service")] + stack.log_paths()
    log_counts = evidence.scan_logs(logs)
    classification = evidence.classify_errors(
        counters.snapshot(), len(records), log_counts)
    for path in logs:
        tail = evidence.read_tail(path, 2000)
        if tail:
            log("log tail %s: %s" % (os.path.basename(path),
                                     tail.replace("\n", " | ")[-600:]))
    aggregates = aggregate_samples(records)
    aggregates["samples"] = records
    db_summary = aggregate_db(records)
    export_summary = aggregate_export(records, counters.snapshot())
    incident_cycles = _series(records, lambda r: _incident_field(r,
                                                                 "cycles_completed"))
    incidents = {
        "enabled": bool(_incident_field(records[-1], "enabled"))
        if records else False,
        "running": bool(_incident_field(records[-1], "running"))
        if records else False,
        "phase": _incident_field(records[-1], "phase") if records else None,
        "cycles_first": incident_cycles[0] if incident_cycles else None,
        "cycles_last": incident_cycles[-1] if incident_cycles else None,
        "cycles_delta": (incident_cycles[-1] - incident_cycles[0])
        if len(incident_cycles) >= 2 else 0,
        "runtime_failures": _incident_field(records[-1], "runtime_failures")
        if records else None,
    }
    http_summary = http_latency_summary(http_windows)
    history_enabled = any(_history_field(record, "enabled") is True
                          for record in records)
    counters_total = counters.snapshot()
    encodings = snapshot_route_encodings(records)
    findings = []
    blockers = [procmetrics.GOROUTINE_BLOCKER]
    if counters_total.get("snapshot_sse_fallbacks"):
        findings.append(
            snapshot_encoding_finding(counters_total["snapshot_sse_fallbacks"]))
        blockers.append(
            "GET /api/v1/snapshot returns the pyval.Value struct internals "
            "instead of the tracker document (observed route encodings: %r); "
            "the soak reads the same published projection from /api/v1/stream, "
            "but the dashboard route needs a Go fix -- see report.findings"
            % (encodings,))
    assertions = evaluate_soak_assertions(
        smoke=smoke, required_minutes=required_minutes,
        measured_minutes=measured_minutes, collector=collector,
        counters=counters_total, classification=classification,
        aggregates=aggregates, db=db_summary, export_summary=export_summary,
        incidents=incidents, http_windows=http_summary,
        exit_code=exit_code, load_ok_min=3 if smoke else 100,
        samples_count=len(records), history_enabled=history_enabled,
        stack_alive=stack_alive)
    failures = assertions.failures()
    if smoke:
        verdict = "SMOKE PASS" if not failures else "FAIL"
    else:
        verdict = "PASS" if not failures else "FAIL"
    report = {
        "experiment": "UM-G2-B Checkpoint D ACTIVE data-plane soak",
        "lane": "soak",
        "verdict": verdict,
        "smoke": smoke,
        "run_id": run_id,
        "required_minutes": required_minutes,
        "measured_minutes": round(measured_minutes, 3),
        "scope": "FORMAL Go service + REAL sing-box service.api collector + "
                 "REAL Reality/Hysteria2 loopback traffic + history writes + "
                 "restricted export + incident pipeline + concurrent HTTP/SSE "
                 "readers. Loopback only; synthetic credentials.",
        "environment": environment_facts(args),
        "collector": collector,
        "service": {"binary_sha256": service_info["sha256"],
                    "source": service_info["source"],
                    "data_dir": "scratch data dir",
                    "history_db_path_kind": "data-dir root (Go layout; the "
                                            "Python runtime uses "
                                            "data-dir/diagnostics - see "
                                            "blockers)",
                    "exit_code": exit_code},
        "singbox": singbox_info,
        "measurements": {
            "process_samples": len(records),
            "http_windows": len(http_windows),
            "http_routes": len(http_summary or {}),
            "aggregates": aggregates,
            "db": db_summary,
            "db_copies": {"database": db_copy, "journal": db_journal,
                          "wal": db_wal},
            "export": export_summary,
            "export_copy": export_copy,
            "health_file": health_copy,
            "incidents": incidents,
            "http": http_summary,
            "snapshot_route_encodings": encodings,
            "counters": counters_total,
        },
        "error_classification": classification,
        "log_scan": {"counts": log_counts, "logs": [
            os.path.relpath(path, artifacts) for path in logs]},
        "assertions": assertions.rows(),
        "failures": failures,
        "findings": findings,
        "blockers": blockers,
        "artifacts": {
            "samples": "samples.jsonl",
            "http_windows": "http-windows.jsonl",
            "phases": "phases.jsonl",
            "heartbeat": "heartbeat.json",
            "logs_dir": "logs/",
        },
    }
    summary = build_soak_summary(report)
    ev.write_json("summary.json", summary, 0o644)
    ev.write_json("report.json", report, 0o644)
    ev.finish_attempt(verdict, measured_minutes,
                      EXIT_OK if verdict in ("PASS", "SMOKE PASS")
                      else EXIT_FAIL)
    print_soak_summary(summary, report)
    return (EXIT_OK if verdict in ("PASS", "SMOKE PASS") else EXIT_FAIL,
            verdict, measured_minutes)


def build_soak_summary(report):
    measurements = report["measurements"]
    aggregates = measurements["aggregates"]
    return {
        "experiment": "UM-G2-B Checkpoint D active data-plane soak",
        "lane": "soak",
        "verdict": report["verdict"],
        "smoke": report["smoke"],
        "duration_minutes": report["measured_minutes"],
        "required_minutes": report["required_minutes"],
        "process_samples": measurements["process_samples"],
        "scope": report["scope"],
        "collector": {
            "kind": report["collector"]["kind"],
            "version": report["collector"]["version"],
            "sha256": report["collector"]["sha256"],
            "api_reachable": report["collector"]["api_reachable"],
            "batch_count_last": aggregates["batch_count"]["last"],
        },
        "rss_bytes": aggregates["rss_bytes"],
        "fds": aggregates["fds"],
        "threads": aggregates["threads"],
        "goroutines": {"available": False,
                       "blocker": procmetrics.GOROUTINE_BLOCKER},
        "cpu_total_seconds": aggregates["cpu_total_seconds"],
        "cpu_delta_seconds": aggregates["cpu_delta_seconds"],
        "singbox_server": {
            "rss_bytes": aggregates["singbox_server_rss_bytes"],
            "cpu_total_seconds": aggregates["singbox_server_cpu_total_seconds"],
        },
        "counters": measurements["counters"],
        "http": measurements["http"],
        "db": measurements["db"],
        "export": measurements["export"],
        "incidents": measurements["incidents"],
        "error_classification": report["error_classification"],
        "assertions": report["assertions"],
        "failures": report["failures"],
        "snapshot_route_encodings": measurements.get(
            "snapshot_route_encodings"),
        "findings": report.get("findings") or [],
        "blockers": report.get("blockers") or [],
    }


def print_soak_summary(summary, report):
    log("VERDICT: %s (%.2f/%.2f min)" % (summary["verdict"],
                                         summary["duration_minutes"],
                                         summary["required_minutes"]))
    for assertion in report["assertions"]:
        log("  %-38s %s  %s"
            % (assertion["name"], "PASS" if assertion["ok"] else "FAIL",
               assertion["detail"]))
    if report["failures"]:
        log("FAILURES: %s" % json.dumps(report["failures"], indent=2))
    for finding in report.get("findings") or []:
        log("FINDING [%s] %s on %s: %s"
            % (finding.get("severity"), finding.get("id"),
               finding.get("route"), finding.get("observed")))
    classification = report["error_classification"]
    if classification["expected"]:
        log("expected error classes: %s"
            % json.dumps(classification["expected"], sort_keys=True))
    if classification["unexpected"]:
        log("UNEXPECTED: %s" % json.dumps(classification["unexpected"],
                                          sort_keys=True))


# ---------------------------------------------------------------------------
# Comparison lane helpers (Python vs Go + near-capacity history)
# ---------------------------------------------------------------------------


def comparison_phase(args, ev, stack, singbox_info, service_info, secret_file,
                     ports, label, runtime_kind, workdir, minutes):
    """Run the identical shorter load against ONE runtime and sample it."""
    safe = "go" if runtime_kind == "go" else "python"
    data_dir, export_path, health_file = _runtime_layouts(
        workdir, "comparison-" + safe)
    prepare_monitor_auth(args, data_dir, workdir, "comparison-" + safe)
    port = lab.free_port("tcp")
    if runtime_kind == "go":
        command = go_service_command(
            args, service_info, data_dir, port, stack.api_url(), secret_file,
            export_path, health_file)
        history_db = os.path.join(data_dir, "history.sqlite3")
    else:
        command = python_service_command(
            args, data_dir, port, ports.service_api, secret_file,
            export_path, health_file)
        history_db = os.path.join(data_dir, "diagnostics", "history.sqlite3")
    runtime = MonitorRuntime(label, command, "http://127.0.0.1:%d" % port,
                            data_dir, history_db, export_path, health_file, ev)
    counters = loadgen.Counters()
    controller = None
    records = []
    exit_code = None
    try:
        ev.phase("C-%s-up" % safe, "starting %s" % label)
        runtime.start()
        runtime.wait_http_ready()
        probe = ServiceProbe(runtime.base_url, counters)
        probe.login()
        controller = loadgen.LoadController(
            runtime.base_url, SYNTHETIC_PASSWORD, ports.http_fixture,
            [ports.socks_reality, ports.socks_hysteria2],
            export_path=export_path,
            churn_workers=args.churn_workers, hold_workers=args.hold_workers,
            http_readers=args.http_readers, sse_readers=args.sse_readers,
            auth_churn=True, pace=args.pace, counters=counters).start()
        probe.fallback_provider = controller.latest_service_snapshot
        consumed = runtime.wait_collector(
            timeout=240,
            fallback_provider=controller.latest_service_snapshot)
        ev.phase("C-%s-load" % safe, "%.1f minutes of identical REAL load"
                 % minutes)
        started = time.time()
        sample_index = 0
        previous = counters.snapshot()
        http_windows = []
        while True:
            target = min((sample_index + 1) * COMPARISON_SAMPLE_SECONDS,
                         minutes * 60.0)
            supervise_until(started + target, runtime, stack, counters)
            elapsed = time.time() - started
            record, total, window = collect_sample(
                ev, runtime, stack, controller, counters, previous,
                controller.latency, probe, None, elapsed,
                min(30.0, minutes * 60.0 / 4.0), sample_index)
            records.append(record)
            if window:
                http_windows.append(window)
            previous = total
            sample_index += 1
            if elapsed >= minutes * 60.0:
                break
        measured = (time.time() - started) / 60.0
        controller.stop()
        controller = None
        time.sleep(3.0)
        exit_code = runtime.stop()
    finally:
        if controller is not None:
            try:
                controller.stop()
            except Exception:  # noqa: BLE001
                pass
        if runtime.alive():
            try:
                runtime.stop()
            except Exception:  # noqa: BLE001
                pass
    log_counts = evidence.scan_logs(
        [ev.log_path(label)] + stack.log_paths())
    classification = evidence.classify_errors(
        counters.snapshot(), len(records), log_counts)
    db_copy = ev.gzip_artifact(history_db,
                               "db/comparison-%s-history.sqlite3.gz" % safe)
    export_copy = ev.copy_artifact(export_path,
                                   "export/comparison-%s-traffic.json" % safe)
    aggregates = aggregate_samples(records)
    aggregates["samples"] = records
    result = {
        "runtime": label,
        "kind": runtime_kind,
        "minutes": round(measured, 3),
        "collector": consumed,
        "exit_code": exit_code,
        "process": aggregates,
        "counters": counters.snapshot(),
        "error_classification": classification,
        "db": aggregate_db(records),
        "db_copy": db_copy,
        "export": aggregate_export(records, counters.snapshot()),
        "export_copy": export_copy,
        "http": http_latency_summary(http_windows),
        "snapshot_route_encodings": snapshot_route_encodings(records),
        "samples_recorded": len(records),
        "service_log_tail": evidence.read_tail(ev.log_path(label), 4000),
    }
    if result["snapshot_route_encodings"] == ["pyval-struct-internals"]:
        result["findings"] = [snapshot_encoding_finding(
            result["counters"].get("snapshot_sse_fallbacks"))]
    return result


def run_capacity_measurements(args, ev, stack, singbox_info, service_info,
                              secret_file, ports, workdir):
    """Near-capacity history DB: real schema/store, query+write latencies."""
    ev.phase("C-capacity-build", "pre-filling the history DB close to the "
                                "documented 64 MiB ceiling with the real "
                                "monitor-v2 schema/store")
    cap_root = _chmod_dir(os.path.join(workdir, "capacity"))
    base_dir = os.path.join(cap_root, "base")
    fixture = capacity.build_near_capacity_db(
        base_dir, fraction=args.capacity_fraction)
    base_db = fixture["db_path"]
    log("near-capacity fixture: %d bytes (%.2f%% of the %d-byte ceiling), "
        "rows=%s" % (fixture["bytes"], fixture["pct_of_ceiling"],
                     fixture["ceiling_bytes"], fixture["rows"]))
    ev.write_json("capacity-fixture.json", fixture, 0o644)
    ev.gzip_artifact(base_db, "db/capacity-base-history.sqlite3.gz")
    results = {"fixture": fixture, "runtimes": {}}
    for runtime_kind, label in (("python", RUNTIME_PYTHON), ("go", RUNTIME_GO)):
        safe = runtime_kind
        data_dir = _chmod_dir(os.path.join(cap_root, safe + "-data"))
        prepare_monitor_auth(args, data_dir, workdir, "capacity-" + safe)
        export_path = os.path.join(
            _chmod_dir(os.path.join(cap_root, safe + "-export")), "traffic.json")
        health_file = os.path.join(cap_root, "health-%s.json" % safe)
        if runtime_kind == "python":
            diag_dir = _chmod_dir(os.path.join(data_dir, "diagnostics"))
            history_db = os.path.join(diag_dir, "history.sqlite3")
        else:
            history_db = os.path.join(data_dir, "history.sqlite3")
        shutil.copyfile(base_db, history_db)
        os.chmod(history_db, 0o600)
        port = lab.free_port("tcp")
        if runtime_kind == "go":
            command = go_service_command(
                args, service_info, data_dir, port, stack.api_url(),
                secret_file, export_path, health_file)
        else:
            command = python_service_command(
                args, data_dir, port, ports.service_api, secret_file,
                export_path, health_file)
        runtime = MonitorRuntime(label + " capacity",
                                 command, "http://127.0.0.1:%d" % port,
                                 data_dir, history_db, export_path,
                                 health_file, ev)
        ev.phase("C-capacity-%s" % safe,
                 "measuring the near-capacity history DB under %s" % label)
        entry = {"runtime": label, "kind": runtime_kind}
        try:
            runtime.start()
            runtime.wait_http_ready()
            # Prove the runtime actually ADOPTED the near-capacity database (a
            # service that answered HTTP while reporting history disabled would
            # not be exercising the store at all).
            probe = ServiceProbe(runtime.base_url, loadgen.Counters())
            probe.login()
            probe_sample = probe.sample()
            entry["history_health"] = (
                (probe_sample.get("timeline") or {}).get("fields") or {}
            ).get("history")
            db_before = capacity.sqlite_metrics(history_db)
            entry["db_before"] = db_before
            entry["query"] = capacity.query_latency_suite(
                runtime.base_url, SYNTHETIC_PASSWORD,
                iterations=args.query_iterations,
                incident_id=fixture.get("incident_id"))
            entry["live_write"] = capacity.live_write_rate(
                history_db, window_seconds=args.capacity_write_window)
            if runtime_kind == "go":
                entry["write"] = capacity.go_marker_write_latency(
                    runtime.base_url, SYNTHETIC_PASSWORD,
                    iterations=args.capacity_iterations)
            entry["exit_code"] = runtime.stop()
        finally:
            if runtime.alive():
                try:
                    runtime.stop()
                except Exception:  # noqa: BLE001
                    pass
        if runtime_kind == "python":
            # The Python store's own write methods are timed in-process at the
            # same near-capacity size, after the runtime released the file.
            entry["write"] = capacity.python_store_write_latency(
                os.path.join(data_dir, "diagnostics"),
                iterations=args.capacity_iterations)
        entry["db_after"] = capacity.sqlite_metrics(history_db)
        entry["db_gzip"] = ev.gzip_artifact(
            history_db, "db/capacity-%s-history.sqlite3.gz" % safe)
        results["runtimes"][label] = entry
        log("capacity %s: db_before=%r db_after=%r query_routes=%s"
            % (label, (entry["db_before"].get("bytes")),
               (entry["db_after"].get("bytes")),
               sorted((entry.get("query") or {}).get("routes", {}))))
    return results


def compare_runtimes(python_result, go_result):
    """Same externally visible counters, side by side, with Go/Python ratios."""
    def metric(result, getter):
        try:
            return getter(result)
        except (KeyError, TypeError, AttributeError):
            return None

    def ratio(go_value, py_value):
        if go_value is None or py_value in (None, 0):
            return None
        return round(float(go_value) / float(py_value), 3)

    comparison = {
        "load_ok": {
            "python": metric(python_result, lambda r: r["counters"]["load_ok"]),
            "go": metric(go_result, lambda r: r["counters"]["load_ok"]),
        },
        "snapshot_200": {
            "python": metric(python_result,
                             lambda r: r["counters"]["snapshot_200"]),
            "go": metric(go_result, lambda r: r["counters"]["snapshot_200"]),
        },
        "sse_frames": {
            "python": metric(python_result,
                             lambda r: r["counters"]["sse_frames"]),
            "go": metric(go_result, lambda r: r["counters"]["sse_frames"]),
        },
        "batch_count_last": {
            "python": metric(python_result,
                             lambda r: r["collector"].get("batch_count")),
            "go": metric(go_result, lambda r: r["collector"].get("batch_count")),
        },
        "history_rows_written": {
            "python": metric(python_result,
                             lambda r: r["db"]["rows"]["timeline_samples"]["delta"]),
            "go": metric(go_result,
                         lambda r: r["db"]["rows"]["timeline_samples"]["delta"]),
        },
        "cpu_total_seconds": {
            "python": metric(python_result,
                             lambda r: r["process"]["cpu_total_seconds"]["last"]),
            "go": metric(go_result,
                         lambda r: r["process"]["cpu_total_seconds"]["last"]),
        },
        "rss_median_bytes": {
            "python": metric(python_result,
                             lambda r: r["process"]["rss_bytes"]["median"]),
            "go": metric(go_result,
                         lambda r: r["process"]["rss_bytes"]["median"]),
        },
        "http_snapshot_median_ms": {
            "python": metric(python_result,
                             lambda r: r["http"]["snapshot"]["median_of_medians_ms"]),
            "go": metric(go_result,
                         lambda r: r["http"]["snapshot"]["median_of_medians_ms"]),
        },
        "http_timeline_median_ms": {
            "python": metric(python_result,
                             lambda r: r["http"]["timeline"]["median_of_medians_ms"]),
            "go": metric(go_result,
                         lambda r: r["http"]["timeline"]["median_of_medians_ms"]),
        },
    }
    for key in list(comparison):
        comparison[key]["ratio_go_over_python"] = ratio(
            comparison[key]["go"], comparison[key]["python"])
    return comparison


def evaluate_comparison_assertions(*, python_result, go_result, comparison,
                                   capacity_results):
    assertions = evidence.Assertions()
    for label, result in ((RUNTIME_PYTHON, python_result),
                          (RUNTIME_GO, go_result)):
        prefix = result["kind"]
        assertions.check(
            "%s_served_http" % prefix,
            (result["counters"].get("snapshot_200") or 0) > 0
            and (result["counters"].get("timeline_200") or 0) > 0,
            "snapshot_200=%r timeline_200=%r"
            % (result["counters"].get("snapshot_200"),
               result["counters"].get("timeline_200")))
        assertions.check(
            "%s_stream_frames" % prefix,
            (result["counters"].get("sse_frames") or 0) > 0,
            "sse_frames=%r" % (result["counters"].get("sse_frames"),))
        assertions.check(
            "%s_real_load" % prefix,
            (result["counters"].get("load_ok") or 0) >= 30,
            "real proxy requests=%r"
            % (result["counters"].get("load_ok"),))
        assertions.check(
            "%s_consumed_real_events" % prefix,
            (result["collector"] or {}).get("batch_count")
            and ((result["collector"] or {}).get("last_success_at") is not None),
            "collector=%r" % (result["collector"],))
        assertions.check(
            "%s_wrote_history" % prefix,
            (result["db"]["rows"].get("timeline_samples", {}).get("delta") or 0) > 0,
            "timeline_samples delta=%r"
            % (result["db"]["rows"].get("timeline_samples", {}).get("delta"),))
        assertions.check(
            "%s_export_writer_active" % prefix,
            (result["export"].get("valid") or 0) > 0,
            "export valid=%r" % (result["export"].get("valid"),))
        assertions.check(
            "%s_no_unexpected_errors" % prefix,
            bool(result["error_classification"].get("ok")),
            "unexpected=%r" % (result["error_classification"].get("unexpected"),))
        assertions.check(
            "%s_no_worker_errors" % prefix,
            (result["counters"].get("worker_errors") or 0) == 0,
            "worker_errors=%r" % (result["counters"].get("worker_errors"),))
    # The FORMAL Go service must shut down cleanly on SIGTERM (exit 0). The
    # Python oracle has no SIGTERM handler in webapp.py, so its observed code is
    # recorded but not asserted; that difference is reported, not hidden.
    assertions.check(
        "go_clean_shutdown",
        go_result["exit_code"] == 0,
        "um-monitor-service exit code=%r"
        % (go_result["exit_code"],))
    assertions.check(
        "python_runtime_exit_recorded",
        python_result["exit_code"] is not None,
        "monitor-v2 exit code=%r (webapp.py installs no SIGTERM handler; "
        "this is recorded, not asserted)"
        % (python_result["exit_code"],))
    assertions.check(
        "same_load_both_runtimes",
        abs((python_result["counters"].get("load_attempts") or 0)
            - (go_result["counters"].get("load_attempts") or 0))
        <= max(30, int(0.5 * (python_result["counters"].get("load_attempts")
                              or 1))),
        "load attempts python=%r go=%r"
        % (python_result["counters"].get("load_attempts"),
           go_result["counters"].get("load_attempts")))
    assertions.check(
        "comparison_counters_present",
        all((comparison[key][kind] is not None)
            for key in comparison for kind in ("python", "go")),
        "comparison counters: %s"
        % json.dumps({key: {kind: comparison[key][kind]
                            for kind in ("python", "go")}
                      for key in comparison}, sort_keys=True)[:1200])
    fixture = capacity_results["fixture"]
    assertions.check(
        "capacity_fixture_near_ceiling",
        75.0 <= fixture["pct_of_ceiling"] < 100.0
        and 0 < fixture["bytes"] <= fixture["ceiling_bytes"],
        "db=%d bytes = %.2f%% of ceiling %d (soft target %d)"
        % (fixture["bytes"], fixture["pct_of_ceiling"],
           fixture["ceiling_bytes"], fixture["soft_target_bytes"]))
    assertions.check(
        "capacity_fixture_real_shape",
        fixture["adoption"].get("enabled") is True
        and (fixture["rows"].get("timeline_samples") or 0) > 0,
        "real-store adoption=%s rows=%s"
        % (fixture["adoption"].get("enabled"), fixture["rows"]))
    for label, entry in capacity_results["runtimes"].items():
        prefix = entry["kind"]
        assertions.check(
            "%s_capacity_history_adopted" % prefix,
            (entry.get("history_health") or {}).get("enabled") is True,
            "history_health=%r" % (entry.get("history_health"),))
        assertions.check(
            "%s_capacity_adopted" % prefix,
            (entry["db_before"].get("bytes") or 0)
            >= int(fixture["ceiling_bytes"] * 0.75),
            "db_before=%r" % (entry["db_before"].get("bytes"),))
        assertions.check(
            "%s_capacity_queries_measured" % prefix,
            bool(entry.get("query")) and all(
                stats["latency"]["count"] >= max(1, 1)
                for stats in entry["query"]["routes"].values()),
            "routes=%s" % sorted((entry.get("query") or {}).get("routes", {})))
        assertions.check(
            "%s_capacity_write_latency_measured" % prefix,
            bool(entry.get("write"))
            and not entry["write"].get("errors")
            and ((entry["write"].get("marker_write")
                  or entry["write"].get("marker_insert") or {}).get("count") or 0)
            >= 1,
            "write=%s" % json.dumps(entry.get("write"), sort_keys=True)[:800])
        assertions.check(
            "%s_capacity_live_write_rate" % prefix,
            (entry.get("live_write", {}).get("rows_written") or 0) > 0,
            "live_write=%r" % (entry.get("live_write"),))
    return assertions


def run_comparison(args, ev, plan):
    if args.comparison_minutes <= 0:
        raise PreconditionError("--comparison-minutes must be positive")
    workdir = _resolve_workdir(args)
    log("lane=comparison comparison_minutes=%.2f capacity_fraction=%.3f"
        % (args.comparison_minutes, args.capacity_fraction))
    ev.phase("C0-preflight", "validating the Linux-only lane preconditions")
    preflight(args)
    ev.phase("C1-preflight", "Python-vs-Go identical load + near-capacity test")
    singbox_info = prepare_singbox(args, workdir)
    service_info = prepare_service_binary(args, workdir)
    creds, secret_file = build_credentials(workdir, singbox_info["path"])
    ports = lab.PortPlan.allocate()
    config_paths = write_singbox_configs(workdir, singbox_info["path"], creds,
                                         ports)
    stack = SingboxStack(workdir, singbox_info, config_paths, ports, ev)
    results = {}
    capacity_results = {}
    try:
        ev.phase("C2-singbox-up", "starting the shared real sing-box stack")
        stack.start()
        results[RUNTIME_PYTHON] = comparison_phase(
            args, ev, stack, singbox_info, service_info, secret_file, ports,
            RUNTIME_PYTHON, "python", workdir, args.comparison_minutes)
        results[RUNTIME_GO] = comparison_phase(
            args, ev, stack, singbox_info, service_info, secret_file, ports,
            RUNTIME_GO, "go", workdir, args.comparison_minutes)
        comparison = compare_runtimes(results[RUNTIME_PYTHON],
                                      results[RUNTIME_GO])
        capacity_results = run_capacity_measurements(
            args, ev, stack, singbox_info, service_info, secret_file, ports,
            workdir)
        ev.phase("C3-verdict", "evaluating comparison + capacity assertions")
        assertions = evaluate_comparison_assertions(
            python_result=results[RUNTIME_PYTHON],
            go_result=results[RUNTIME_GO],
            comparison=comparison,
            capacity_results=capacity_results)
        failures = assertions.failures()
        verdict = "PASS" if not failures else "FAIL"
        findings = []
        for label, result in results.items():
            findings.extend(result.get("findings") or [])
        blockers = [
            procmetrics.GOROUTINE_BLOCKER,
            "the Go runtime writes its history database at <data-dir>/"
            "history.sqlite3 while monitor-v2 writes <data-dir>/diagnostics/"
            "history.sqlite3 (service.go passes cfg.DataDir to history.Open; "
            "webapp.py joins 'diagnostics'). This lane copies the same "
            "fixture to each runtime's own expected path and records the "
            "path divergence; aligning them would be a Go change.",
        ]
        if any(finding.get("id") == "snapshot-route-returns-pyval-struct"
               for finding in findings):
            blockers.append(
                "GET /api/v1/snapshot returns the pyval.Value struct internals "
                "instead of the tracker document; the Go comparison phase reads "
                "the same published projection from /api/v1/stream. See "
                "report.findings.")
        report = {
            "experiment": "UM-G2-B Checkpoint D comparison "
                          "(Python monitor-v2 vs formal Go service)",
            "lane": "comparison",
            "verdict": verdict,
            "run_id": ev.run_id,
            "scope": "Identical REAL load (same real sing-box stack, same "
                     "churn/reader load) against the Python monitor-v2 runtime "
                     "and the formal Go service, then a near-capacity history "
                     "SQLite measurement (real schema/store) of query and write "
                     "latency at that size. Loopback only.",
            "environment": environment_facts(args),
            "singbox": singbox_info,
            "comparison_minutes": args.comparison_minutes,
            "runtimes": results,
            "ratios": comparison,
            "capacity": capacity_results,
            "assertions": assertions.rows(),
            "failures": failures,
            "findings": findings,
            "blockers": blockers,
            "artifacts": {
                "phases": "phases.jsonl",
                "heartbeat": "heartbeat.json",
                "db": "db/",
                "logs": "logs/",
            },
        }
        summary = {
            "experiment": report["experiment"],
            "verdict": verdict,
            "comparison_minutes": args.comparison_minutes,
            "runtimes": {
                label: {
                    "minutes": result["minutes"],
                    "exit_code": result["exit_code"],
                    "counters": result["counters"],
                    "http": result["http"],
                    "process": {
                        "cpu_total_seconds": result["process"]["cpu_total_seconds"],
                        "rss_bytes": result["process"]["rss_bytes"],
                    },
                    "db": result["db"],
                }
                for label, result in results.items()
            },
            "ratios": comparison,
            "capacity": {
                "fixture": {
                    "bytes": capacity_results["fixture"]["bytes"],
                    "pct_of_ceiling": capacity_results["fixture"]["pct_of_ceiling"],
                    "rows": capacity_results["fixture"]["rows"],
                    "adoption": capacity_results["fixture"]["adoption"],
                },
                "runtimes": {
                    label: {
                        "db_before_bytes": entry["db_before"].get("bytes"),
                        "db_after_bytes": entry["db_after"].get("bytes"),
                        "query": entry.get("query"),
                        "write": entry.get("write"),
                        "live_write": entry.get("live_write"),
                    }
                    for label, entry in capacity_results["runtimes"].items()
                },
            },
            "assertions": assertions.rows(),
            "failures": failures,
            "findings": findings,
            "blockers": blockers,
        }
        ev.write_json("summary.json", summary, 0o644)
        ev.write_json("report.json", report, 0o644)
        ev.finish_attempt(verdict, args.comparison_minutes,
                          EXIT_OK if verdict == "PASS" else EXIT_FAIL)
        log("comparison VERDICT: %s" % verdict)
        for assertion in report["assertions"]:
            log("  %-44s %s  %s"
                % (assertion["name"], "PASS" if assertion["ok"] else "FAIL",
                   assertion["detail"]))
        for finding in findings:
            log("FINDING [%s] %s on %s: %s"
                % (finding.get("severity"), finding.get("id"),
                   finding.get("route"), finding.get("observed")))
        return (EXIT_OK if verdict == "PASS" else EXIT_FAIL, verdict,
                args.comparison_minutes)
    finally:
        stack.stop()


# ---------------------------------------------------------------------------
# Static self-check (runs on any OS; no network, no Linux)
# ---------------------------------------------------------------------------


def _read(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def self_check():
    """Verify the driver's assumptions still hold against the sources it cites.

    This is not protocol evidence. It exists so that a drift in a flag name, a
    route, a schema constant or the workflow's own shape fails in seconds on a
    dev host instead of 20 minutes into a real run -- and it greps the exact
    files/lines the driver's docstrings cite.
    """
    import re

    problems = []
    checks = []

    def check(name, condition, detail=""):
        checks.append((name, bool(condition), detail))
        if not condition:
            problems.append("%s: %s" % (name, detail))

    def must_contain(path, needle, label):
        try:
            source = _read(path)
        except OSError as exc:
            check(label, False, "cannot read %s: %s" % (path, exc))
            return
        check(label, needle in source,
              "%r not found in %s" % (needle, os.path.basename(path)))

    def must_match(path, pattern, label):
        try:
            source = _read(path)
        except OSError as exc:
            check(label, False, "cannot read %s: %s" % (path, exc))
            return
        check(label, re.search(pattern, source) is not None,
              "pattern %r not found in %s" % (pattern, os.path.basename(path)))

    # 1. The formal service's flags. Each needle below is the exact declaration
    #    in um/cmd/um-monitor-service/main.go, including the flag's Go type.
    main_go = os.path.join(UM_DIR, "cmd", "um-monitor-service", "main.go")
    flag_needles = {
        "data-dir": 'flags.String("data-dir"',
        "listen": 'flags.String("listen"',
        "port": 'flags.Int("port"',
        "url": 'flags.String("url"',
        "secret-file": 'flags.String("secret-file"',
        "poll": 'flags.Float64("poll"',
        "interval": 'flags.Float64("interval"',
        "closed-ttl": 'flags.Float64("closed-ttl"',
        "traffic-export-file": 'flags.String("traffic-export-file"',
        "traffic-export-inbound": 'flags.Var(&exportInbounds, '
                                  '"traffic-export-inbound"',
        "journal-exchange-dir": 'flags.String("journal-exchange-dir"',
        "management-socket": 'flags.String("management-socket"',
        "health-file": 'flags.String("health-file"',
        "monitor-version": 'flags.String("monitor-version"',
        "verbose": 'flags.Bool("verbose"',
    }
    for flag_name, needle in flag_needles.items():
        must_contain(main_go, needle, "service flag --%s exists" % flag_name)

    # 2. The SSE route and the CSRF header name this lane drives.
    must_contain(os.path.join(UM_DIR, "internal", "monitorcore", "monitorweb",
                              "routes.go"),
                 '/api/v1/stream', "SSE route /api/v1/stream")
    must_contain(os.path.join(UM_DIR, "internal", "monitorcore", "monitorweb",
                              "server.go"),
                 'request.Header.Get("X-CSRF-Token")', "CSRF header name")

    # 3. The collector transport path and the tracker snapshot keys.
    must_contain(os.path.join(UM_DIR, "internal", "monitorcore", "wire",
                              "grpcweb.go"),
                 "/daemon.StartedService/SubscribeConnections",
                 "collector gRPC-Web service path")
    must_contain(os.path.join(UM_DIR, "internal", "monitorcore", "tracker",
                              "tracker.go"),
                 '"batch_count"', "tracker snapshot batch_count key")
    must_contain(os.path.join(UM_DIR, "internal", "monitorcore", "tracker",
                              "tracker.go"),
                 '"active_connections"', "tracker snapshot active key")

    # 4. The incident status projection the timeline sampler reads.
    must_contain(os.path.join(UM_DIR, "internal", "monitorservice",
                              "surface_timeline.go"),
                 '"incident_runtime"', "timeline incident_runtime projection")

    # 5. History cadence + capacity constants: schema.json must agree with the
    #    Python store's own constants, because both runtimes embed/port them.
    schema_path = os.path.join(UM_DIR, "internal", "monitorcore", "history",
                               "testdata", "schema.json")
    schema = evidence.read_json_file(schema_path) or {}
    retention = schema.get("retention") or {}
    monitor_history = os.path.join(MONITOR_DIR, "web", "incident_history.py")
    monitor_source = ""
    try:
        monitor_source = _read(monitor_history)
    except OSError as exc:
        check("monitor-v2 history store present", False, str(exc))
    check("history db_name", schema.get("db_name") == "history.sqlite3",
          "schema.json db_name=%r" % (schema.get("db_name"),))
    check("history schema version", schema.get("schema_version") == 5,
          "schema.json schema_version=%r" % (schema.get("schema_version"),))
    check("history ceiling is 64 MiB",
          retention.get("ceiling_bytes") == 64 * 1024 * 1024,
          "ceiling_bytes=%r" % (retention.get("ceiling_bytes"),))
    check("history soft target is 48 MiB",
          retention.get("target_bytes") == 48 * 1024 * 1024,
          "target_bytes=%r" % (retention.get("target_bytes"),))
    check("history retention is 7 days",
          retention.get("seconds") == 7 * 86400.0,
          "seconds=%r" % (retention.get("seconds"),))
    check("python store agrees on the ceiling",
          "RETENTION_CEILING_BYTES = 64 * 1024 * 1024" in monitor_source,
          "monitor-v2 RETENTION_CEILING_BYTES drifted")
    check("python store agrees on the soft target",
          "RETENTION_TARGET_BYTES = 48 * 1024 * 1024" in monitor_source,
          "monitor-v2 RETENTION_TARGET_BYTES drifted")

    # 6. The two runtimes' history-store paths are DIFFERENT; the driver copies
    #    the near-capacity fixture to each expected path. If a future change
    #    aligns them, the self-check fails so the driver is updated deliberately.
    must_match(os.path.join(UM_DIR, "internal", "monitorservice", "service.go"),
               r"Dir:\s+cfg\.DataDir", "Go history store uses cfg.DataDir")
    must_contain(os.path.join(MONITOR_DIR, "webapp.py"),
                 'os.path.join(data_dir, "diagnostics")',
                 "python history store uses data-dir/diagnostics")
    driver_source = ""
    try:
        driver_source = _read(os.path.abspath(__file__))
    except OSError as exc:
        check("driver source readable", False, str(exc))
    check("history path divergence documented",
          "diagnostics" in driver_source and "history.sqlite3" in driver_source
          and "blockers" in driver_source,
          "the Go/Python diagnostics path divergence must stay documented in "
          "the comparison blockers")

    # 7. The shared lab helpers this driver reuses (never edits).
    for attribute in ("download_pinned_singbox", "assert_singbox_version",
                      "build_credentials", "build_singbox_server_config",
                      "build_singbox_client_config",
                      "build_singbox_tls_target_config", "write_json",
                      "singbox_check", "PayloadServer", "ManagedProcess",
                      "run_curl_socks", "monitor_setup_command",
                      "monitor_serve_command", "HttpClient",
                      "validate_export_file", "try_read_json", "free_port",
                      "EXPECTED_TAGS"):
        check("lab.%s available" % attribute, hasattr(lab, attribute),
              "um_lt_lab_lib.%s is missing" % attribute)
    check("pinned sing-box version present",
          getattr(lab, "PINNED_SINGBOX_VERSION", "") == "1.14.5",
          "PINNED_SINGBOX_VERSION=%r" % (
              getattr(lab, "PINNED_SINGBOX_VERSION", None),))
    check("pinned sing-box sha256 is 64 hex",
          re.fullmatch(r"[0-9a-f]{64}",
                       getattr(lab, "PINNED_SINGBOX_SHA256", "") or "")
          is not None,
          "PINNED_SINGBOX_SHA256 is not 64 lowercase hex")
    must_contain(os.path.join(HERE, "um_lt_lab_lib.py"), '"type": "api"',
                 "service.api enabled by the real sing-box server config")
    check("export contract kinds match the real inbound tags",
          tuple(lab.EXPECTED_TAGS) == (("vless-in", "reality"),
                                       ("hy2-in", "hysteria2")),
          "EXPECTED_TAGS=%r" % (lab.EXPECTED_TAGS,))

    # 8. The closed counter vocabulary must partition into classification buckets
    #    (so "zero unclassified errors" cannot hide a new error counter).
    for problem in evidence.registry_is_partitioned():
        check("counter registry partitioned", False, problem)

    # 9. The support package exposes what the driver calls.
    for module, attributes in (
            (procmetrics, ("ProcessSampler", "GOROUTINE_BLOCKER")),
            (loadgen, ("Counters", "LatencyWindow", "LoadController",
                       "request_json", "login")),
            (capacity, ("build_near_capacity_db", "python_store_write_latency",
                        "query_latency_suite", "go_marker_write_latency",
                        "sqlite_metrics", "live_write_rate"))):
        for attribute in attributes:
            check("%s.%s available" % (module.__name__, attribute),
                  hasattr(module, attribute),
                  "%s.%s is missing" % (module.__name__, attribute))

    # 10. The workflow itself: the deliverable must keep the contract shape.
    try:
        workflow_text = _read(WORKFLOW_PATH)
    except OSError as exc:
        workflow_text = ""
        check("workflow file present", False, str(exc))
    for needle, label in (
            ("workflow_dispatch", "workflow_dispatch trigger"),
            ("timeout-minutes: 150", "soak job 150 minute timeout"),
            ("g2b_active_soak.py", "workflow runs the soak driver"),
            ("if: always()", "workflow uploads evidence always"),
            ("g2b_soak/", "workflow push filter covers its own support files"),
            ("--smoke", "workflow documents the --smoke dispatch"),
            ("--lane comparison", "workflow has the comparison lane"),
    ):
        check(label, needle in workflow_text,
              "missing %r in the workflow" % (needle,))

    for name, ok, detail in checks:
        print("%s %s" % ("PASS" if ok else "FAIL", name))
    if problems:
        print("\nSELF-CHECK FAIL: %d problem(s)" % len(problems))
        for problem in problems:
            print("  - %s" % problem)
        return EXIT_FAIL
    print("\nSELF-CHECK PASS: %d checks" % len(checks))
    return EXIT_OK


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main(argv=None):
    args = make_parser().parse_args(argv)
    if args.self_check:
        return self_check()

    artifacts = _resolve_artifacts(args)
    smoke = args.smoke is not None
    plan = {
        "lane": args.lane,
        "minutes": float(args.smoke) if smoke else float(args.minutes),
        "smoke": smoke,
        "comparison_minutes": args.comparison_minutes,
        "capacity_fraction": args.capacity_fraction,
        "churn_workers": args.churn_workers,
        "http_readers": args.http_readers,
        "sse_readers": args.sse_readers,
    }
    attempt = 1
    if args.resume:
        previous = evidence.read_json_file(os.path.join(artifacts, "run.json"))
        if isinstance(previous, dict) and isinstance(previous.get("attempts"),
                                                     list):
            attempt = len(previous["attempts"]) + 1
    run_id = uuid.uuid4().hex
    ev = evidence.Evidence(artifacts, args.lane, run_id, attempt=attempt,
                           smoke=smoke, resume=args.resume)
    ev.begin_run(plan)
    log("run_id=%s attempt=%d artifacts=%s" % (run_id, attempt, artifacts))
    heartbeat = HeartbeatThread(ev, interval=10.0).start()
    exit_code = EXIT_FAIL
    verdict = "FAIL"
    measured_minutes = 0.0
    try:
        if args.lane == "soak":
            exit_code, verdict, measured_minutes = run_soak(args, ev, plan)
        else:
            exit_code, verdict, measured_minutes = run_comparison(args, ev, plan)
    except PreconditionError as exc:
        exit_code, verdict = EXIT_PRECONDITION, "PRECONDITION FAILED"
        log("PRECONDITION FAILED: %s" % exc)
        _write_failure_artifacts(ev, plan, verdict, exc)
    except SkippedLane as exc:
        exit_code, verdict = EXIT_SKIP, "SKIP"
        log("SKIPPED (never a PASS): %s" % exc)
        _write_failure_artifacts(ev, plan, verdict, exc)
    except (SoakFailure, AssertionError) as exc:
        exit_code, verdict = EXIT_FAIL, "FAIL"
        log("FAILED: %s" % exc)
        _write_failure_artifacts(ev, plan, verdict, exc)
    except Exception as exc:  # noqa: BLE001 - a lab defect must still leave evidence
        exit_code, verdict = EXIT_FAIL, "FAIL"
        detail = "%s: %s\n%s" % (type(exc).__name__, exc,
                                 traceback.format_exc()[-4000:])
        eprint("UNEXPECTED LAB DEFECT:\n%s" % detail)
        _write_failure_artifacts(ev, plan, verdict, detail)
    finally:
        heartbeat.stop()
        try:
            ev.finish_attempt(verdict, measured_minutes, exit_code)
        except OSError:
            pass
        ev.heartbeat(final=True, verdict=verdict, exit_code=exit_code)
        log("artifacts: %s" % artifacts)
        log("result: verdict=%s exit_code=%d" % (verdict, exit_code))
    return exit_code


def _write_failure_artifacts(ev, plan, verdict, detail):
    """Always leave a diagnosable report, even when the driver itself broke."""
    try:
        report = {
            "experiment": "UM-G2-B Checkpoint D active data-plane soak",
            "lane": plan.get("lane"),
            "verdict": verdict,
            "plan": plan,
            "detail": str(detail)[-8000:],
            "assertions": [],
            "blockers": [procmetrics.GOROUTINE_BLOCKER],
            "note": "The run did not reach its measurement phase. The phase "
                    "markers (phases.jsonl) and the heartbeat show how far it "
                    "got; child logs are under logs/.",
        }
        ev.write_json("report.json", report, 0o644)
        ev.write_json("summary.json", {"verdict": verdict,
                                       "detail": str(detail)[-2000:]}, 0o644)
    except OSError:
        pass


if __name__ == "__main__":
    sys.exit(main())
