#!/usr/bin/env python3
"""UM-G2-A §13 — real-protocol qualification of the Go Monitor Core.

The chain under test, with nothing simulated at either end:

    real sing-box (Reality VLESS + Hysteria2 inbounds, official api service)
        -> um-monitor-core-lab  (Go: wire -> collector -> tracker -> export writer)
        -> restricted traffic export (/run/singbox-monitor-export/traffic.json shape)
        -> existing um-agent    (rev-7 consumer, unmodified)

This is deliberately NOT the full `linux_traffic_e2e_lab.py` matrix. That lab also
exercises the monitor's web surface, which is G2-B and does not exist in Go yet.
What is proved here is the part G2-A actually owns: that the Go core can consume a
real sing-box stream, attribute and count real traffic per inbound, publish a
contract-valid restricted export with the right permissions and no secret in it, and
be consumed by the shipped agent without any wire change.

Every stage is independent and reports PASS / FAIL / SKIP with a reason. A skipped
stage is never reported as a pass (UM-G1-A learned that one the hard way: a "no
skips" gate that was passing on skips).

Usage (Linux; needs a real sing-box release and curl):

    python3 um/deploy/lab/go_monitor_core_lab.py --stage core-export-fresh
    python3 um/deploy/lab/go_monitor_core_lab.py            # every stage

The only external network operation is downloading the pinned, SHA-256-verified
official sing-box release. No production host, Cloudflare route, DNS name, paid
resource or repository secret is referenced anywhere in this file.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)

import um_lt_lab_lib as lab  # noqa: E402

UM_DIR = os.path.join(REPO_ROOT, "um")
LAB_BIN_NAME = "um-monitor-core-lab"
MAX_EXPORT_BYTES = 64 * 1024

# The four things a Go-core export must never contain, whatever else it carries.
SECRET_SENTINELS = [
    lab.SYNTHETIC_API_SECRET,
    lab.SYNTHETIC_USER_REALITY,
    lab.SYNTHETIC_USER_HYSTERIA2,
    "127.0.0.1",
]

STAGES = [
    ("core-export-fresh",
     "Go core publishes a contract-valid, fresh, correctly-permissioned export "
     "with no secret and no network literal in it"),
    ("core-traffic-attribution",
     "real Reality + Hysteria2 traffic concurrently -> per-inbound direction "
     "counters bounded by the independent curl measurement"),
    ("core-lifecycle",
     "connect/close/reconnect: a closed connection is banked, a reconnect is a "
     "new id, and a counter reset is not spliced into the previous total"),
    ("core-restart-epoch",
     "restarting the core changes source_epoch, removes the previous file and "
     "never carries a total across the boundary"),
    ("core-stale",
     "sing-box stop -> monitor_stale, counters not zeroed; sing-box restart -> "
     "fresh recovery without fabricated peaks"),
    ("core-agent-smoke",
     "the shipped um-agent accepts the Go-produced file (requires --agent-bin)"),
]


def eprint(*args) -> None:
    print(*args, file=sys.stderr, flush=True)


class LabFailure(AssertionError):
    pass


def require(condition, message: str) -> None:
    if not condition:
        raise LabFailure(message)


# The Go contract's own key lists and bounds, parsed from the source rather than
# restated here: a self-check that re-typed the values would agree with itself.
GO_CONTRACT = os.path.join(UM_DIR, "internal", "monitorcore", "export", "contract.go")


def go_string_list(name: str) -> list[str]:
    import re
    source = open(GO_CONTRACT, encoding="utf-8").read()
    match = re.search(r"var %s = \[\]string\{(.*?)\n\}" % re.escape(name),
                      source, re.S)
    if not match:
        raise LabFailure("%s not found in the Go export contract" % name)
    return re.findall(r'"([^"]+)"', match.group(1))


def self_check() -> int:
    """Static checks that need no sing-box and no network.

    This is NOT protocol evidence and never claims to be: it catches contract drift
    between the lab, the Go writer and the frozen export contract, which is the class
    of defect that would otherwise only appear 20 minutes into a real-protocol run.
    """
    problems: list[str] = []

    names = [name for name, _ in STAGES]
    if sorted(names) != sorted(STAGE_FUNCS):
        problems.append("stage table and STAGE_FUNCS disagree: %r vs %r"
                        % (names, sorted(STAGE_FUNCS)))
    if len(set(names)) != len(names):
        problems.append("duplicate stage name in the table")

    keys = go_string_list("ExportKeys")
    if sorted(keys) != sorted(lab.EXPORT_KEYS):
        problems.append("export key set drifted: Go-only %r, lab-only %r"
                        % (sorted(set(keys) - set(lab.EXPORT_KEYS)),
                           sorted(set(lab.EXPORT_KEYS) - set(keys))))

    row_keys = go_string_list("InboundKeys")
    lab_row_keys = sorted(lab.EXPORT_INBOUND_KEYS)
    if sorted(row_keys) != lab_row_keys:
        problems.append("inbound row key set drifted: Go-only %r, lab-only %r"
                        % (sorted(set(row_keys) - set(lab_row_keys)),
                           sorted(set(lab_row_keys) - set(row_keys))))

    source = open(GO_CONTRACT, encoding="utf-8").read()
    for label, want, pattern in (
            ("schema", lab.EXPORT_SCHEMA, r'Schema\s*=\s*"([^"]+)"'),
            ("source", lab.EXPORT_SOURCE, r'Source\s*=\s*"([^"]+)"'),
            ("counter_scope", lab.COUNTER_SCOPE, r'CounterScope\s*=\s*"([^"]+)"'),
            ("exactness", lab.EXACTNESS, r'Exactness\s*=\s*"([^"]+)"'),
    ):
        import re
        found = re.search(pattern, source)
        if not found:
            problems.append("cannot read %s from the Go contract" % label)
        elif found.group(1) != want:
            problems.append("%s drifted: Go %r, lab %r"
                            % (label, found.group(1), want))

    import re
    bound = re.search(r"MaxExportBytes\s*=\s*(\d+)\s*\*\s*(\d+)", source)
    if bound:
        go_bound = int(bound.group(1)) * int(bound.group(2))
        if go_bound != MAX_EXPORT_BYTES:
            problems.append("export byte bound drifted: Go %d, lab %d"
                            % (go_bound, MAX_EXPORT_BYTES))
    else:
        problems.append("cannot read MaxExportBytes from the Go contract")

    if problems:
        for problem in problems:
            print("SELF-CHECK FAIL: %s" % problem)
        return 1
    print("SELF-CHECK PASS: %d stages, %d document keys, %d row keys, all "
          "identities and bounds agree with the Go contract"
          % (len(names), len(keys), len(row_keys)))
    return 0


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="UM-G2-A real-protocol qualification of the Go Monitor Core")
    parser.add_argument("--stage", action="append", default=[], dest="stages",
                        help="run only the named stage (repeatable)")
    parser.add_argument("--list-stages", action="store_true")
    parser.add_argument("--self-check", action="store_true",
                        help="static contract checks only (no sing-box, no network)")
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--artifacts", default=None)
    parser.add_argument("--singbox-bin", default=os.environ.get("SINGBOX_BIN"))
    parser.add_argument("--core-bin", default=None,
                        help="use an existing um-monitor-core-lab binary")
    parser.add_argument("--agent-bin", default=None,
                        help="shipped um-agent; enables core-agent-smoke")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    return parser


def selected_stages(requested: list[str]) -> list[tuple[str, str]]:
    if not requested:
        return list(STAGES)
    known = {name for name, _ in STAGES}
    for name in requested:
        if name not in known:
            raise SystemExit("unknown stage %r (known: %s)"
                             % (name, ", ".join(sorted(known))))
    return [(name, text) for name, text in STAGES if name in requested]


def build_core_binary(workdir: str, explicit: str | None) -> str:
    if explicit:
        if not os.path.isfile(explicit):
            raise LabFailure("--core-bin points at a missing file: %s" % explicit)
        return explicit
    target = os.path.join(workdir, "bin", LAB_BIN_NAME)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    result = lab.run_capture(
        ["go", "build", "-trimpath", "-o", target, "./cmd/" + LAB_BIN_NAME],
        timeout=300, cwd=UM_DIR)
    if result.returncode != 0:
        raise LabFailure("go build %s failed:\n%s\n%s"
                         % (LAB_BIN_NAME, result.stdout, result.stderr))
    return target


class CoreLab:
    """One isolated run: real sing-box + the Go core + real clients."""

    def __init__(self, args) -> None:
        self.args = args
        self.workdir = args.workdir or tempfile.mkdtemp(prefix="um-g2a-core-")
        self.artifacts = args.artifacts or os.path.join(self.workdir, "artifacts")
        lab.ensure_dir(self.workdir)
        lab.ensure_dir(self.artifacts)

        self.singbox = None
        self.core = None
        self.agent = None
        self.tls_target = None
        self.payload = None
        self.server = None
        self.client_reality = None
        self.client_hysteria2 = None
        self.procs: list = []
        self.creds = None
        self.ports = None
        self.paths = None

        self.data_dir = os.path.join(self.workdir, "core-data")
        self.export_dir = os.path.join(self.workdir, "export")
        self.export_path = os.path.join(self.export_dir, "traffic.json")
        self.secret_file = os.path.join(self.workdir, "service-api.secret")
        self.ledger = lab.TrafficLedger()
        self.stage_results: list[dict] = []

    # -- setup ------------------------------------------------------------

    def echo(self, message: str) -> None:
        if not self.args.quiet:
            print(message, flush=True)

    def prepare(self) -> None:
        if self.args.singbox_bin:
            if not os.path.isfile(self.args.singbox_bin):
                raise LabFailure("--singbox-bin points at a missing file")
            self.singbox = self.args.singbox_bin
        else:
            self.echo("downloading pinned sing-box %s (%s)"
                      % (lab.PINNED_SINGBOX_VERSION, lab.PINNED_SINGBOX_ARCHIVE))
            self.singbox = lab.download_pinned_singbox(self.workdir)
        lab.assert_singbox_version(self.singbox)

        self.ports = lab.PortPlan.allocate()
        cert_dir = os.path.join(self.workdir, "certs")
        lab.ensure_dir(cert_dir)
        self.creds = lab.build_credentials(cert_dir, self.singbox)
        self.paths = lab.write_singbox_configs(self.workdir, self.creds, self.ports)

        # Every config must pass the real binary's own check before anything runs;
        # a config the binary rejects would make the whole run a lab bug report.
        for name in ("server", "client_reality", "client_hysteria2", "tls_target"):
            result = lab.singbox_check(self.singbox, self.paths[name])
            require(result.returncode == 0,
                    "sing-box check rejected %s: %s" % (name, result.stderr))

        lab.write_text(self.secret_file, self.creds.service_api_secret + "\n", 0o600)
        lab.ensure_dir(self.data_dir)
        lab.ensure_dir(self.export_dir)
        if os.name == "posix":
            os.chmod(self.export_dir, 0o2750)

        self.core_bin = build_core_binary(self.workdir, self.args.core_bin)

    def start_fixtures(self) -> None:
        self.payload = lab.PayloadServer(self.ports.http_fixture).start()
        # Reality's handshake target is a second real sing-box process, not a
        # Python TLS server: the pinned 1.14.5 client/server pair interoperates
        # with it, and a Python/OpenSSL target does not.
        self.tls_target = self._spawn(
            "tls-target",
            [self.singbox, "run", "-c", self.paths["tls_target"]])
        lab.wait_port("127.0.0.1", self.ports.handshake_tls, timeout=20)

    def start_singbox(self) -> None:
        self.server = self._spawn(
            "singbox-server", [self.singbox, "run", "-c", self.paths["server"]])
        lab.wait_port("127.0.0.1", self.ports.service_api, timeout=20)
        lab.wait_port("127.0.0.1", self.ports.reality_tcp, timeout=20)

    def start_clients(self) -> None:
        self.client_reality = self._spawn(
            "singbox-client-reality",
            [self.singbox, "run", "-c", self.paths["client_reality"]])
        self.client_hysteria2 = self._spawn(
            "singbox-client-hysteria2",
            [self.singbox, "run", "-c", self.paths["client_hysteria2"]])
        lab.wait_port("127.0.0.1", self.ports.socks_reality, timeout=20)
        lab.wait_port("127.0.0.1", self.ports.socks_hysteria2, timeout=20)

    def start_core(self, inbounds=None) -> None:
        specs = inbounds if inbounds is not None else lab.EXPECTED_TAGS
        command = [
            self.core_bin,
            "--url", "http://127.0.0.1:%d" % self.ports.service_api,
            "--secret-file", self.secret_file,
            "--traffic-export-file", self.export_path,
            "--poll", "0.5", "--interval", "0.5", "--closed-ttl", "120",
            "--verbose",
        ]
        for tag, kind in specs:
            command += ["--traffic-export-inbound", "%s:%s" % (tag, kind)]
        self.core = self._spawn("core", command)

    def start_core_without_export(self) -> None:
        command = [
            self.core_bin,
            "--url", "http://127.0.0.1:%d" % self.ports.service_api,
            "--secret-file", self.secret_file,
            "--poll", "0.5", "--interval", "0.5", "--closed-ttl", "120",
        ]
        self.core = self._spawn("core-no-export", command)

    def _spawn(self, name: str, command: list):
        process = lab.ManagedProcess(
            name=name, command=command,
            log_path=os.path.join(self.artifacts, name + ".log"))
        process.start()
        self.procs.append(process)
        return process

    def stop_core(self, timeout: float = 10.0) -> None:
        if self.core is not None:
            self.core.terminate(timeout)
            self.core = None

    def stop_runtime(self) -> None:
        """Tear down everything a stage started, so the next stage starts clean.

        Every stage begins with start_fixtures()/start_singbox(), and both bind the
        fixed ports in the plan. Leaving the previous stage's servers up made the
        SECOND stage die with "Address already in use" instead of reporting its own
        result -- one stage's failure was being reported as the next stage's failure.
        """
        self.stop_core()
        for name in ("client_reality", "client_hysteria2", "server", "tls_target"):
            process = getattr(self, name, None)
            if process is not None:
                try:
                    process.terminate(10.0)
                except Exception:  # noqa: BLE001 - teardown never masks a result
                    pass
                setattr(self, name, None)
        if self.payload is not None:
            try:
                self.payload.stop()
            except Exception:  # noqa: BLE001
                pass
            self.payload = None

    # -- helpers ----------------------------------------------------------

    def export(self, predicate=None, timeout: float = 45.0) -> dict:
        return lab.wait_for_export(
            self.export_path, timeout, predicate=predicate,
            description="a valid Go-core traffic export")

    def fetch(self, protocol: str, size: int = 262144) -> int:
        """Push one real download through the named protocol; return measured bytes."""
        socks = (self.ports.socks_reality if protocol == "reality"
                 else self.ports.socks_hysteria2)
        url = "http://127.0.0.1:%d/payload/%d" % (self.ports.http_fixture, size)
        result = lab.run_curl_socks(socks, url)
        require(result.ok, "%s download failed: %s" % (protocol, result.stderr))
        return result.size_download

    def upload(self, protocol: str, size: int = 131072) -> int:
        socks = (self.ports.socks_reality if protocol == "reality"
                 else self.ports.socks_hysteria2)
        url = "http://127.0.0.1:%d/upload/%d" % (self.ports.http_fixture, size)
        result = lab.run_curl_socks(socks, url, method="POST",
                                    upload_bytes=b"U" * size)
        require(result.ok, "%s upload failed: %s" % (protocol, result.stderr))
        return result.size_upload

    def hold_connection(self, seconds: float = 10.0):
        """Open a real connection through the Reality inbound and keep it open.

        A completed fetch cannot demonstrate `active_connections`: by the time curl
        returns, the connection is closed and the monitor is right to report zero.
        The payload server's /hold endpoint sends headers and then idles, so the
        connection is genuinely in flight while the export is polled.

        The caller must terminate the returned process; it is also tracked in
        self.procs, so teardown cannot leak it.
        """
        curl = shutil.which("curl")
        if not curl:
            raise LabFailure("curl is required to hold a connection open")
        url = "http://127.0.0.1:%d/hold?seconds=%.0f" % (
            self.ports.http_fixture, seconds)
        return self._spawn("hold", [
            curl, "-sS", "--max-time", "%.0f" % (seconds + 10.0),
            "--socks5-hostname", "127.0.0.1:%d" % self.ports.socks_reality,
            "-o", os.devnull if os.name != "nt" else "NUL", url,
        ])

    def observed(self, normalized: dict, tag: str, direction: str):
        return lab.export_observed(normalized, tag, direction)

    def assert_privacy(self, normalized: dict) -> list:
        findings = lab.privacy_scan_export(
            normalized["raw"], normalized["raw_bytes"], SECRET_SENTINELS)
        require(not findings, "export leaked: %s" % json.dumps(findings)[:800])
        return findings

    # -- teardown ---------------------------------------------------------

    def cleanup(self) -> None:
        for process in reversed(self.procs):
            try:
                process.terminate(5.0)
            except Exception:  # noqa: BLE001 - teardown never masks a result
                pass
        for server in (self.payload, self.tls_target):
            try:
                if hasattr(server, "stop"):
                    server.stop()
            except Exception:  # noqa: BLE001
                pass
        if not self.args.keep and not self.args.workdir:
            shutil.rmtree(self.workdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Stages
# ---------------------------------------------------------------------------


def stage_export_fresh(run: CoreLab) -> dict:
    run.start_fixtures()
    run.start_singbox()
    run.start_core()

    document = run.export(predicate=lambda doc: not doc["raw"]["monitor_stale"])
    normalized = document["raw"]

    require(len(normalized["inbounds"]) == 2,
            "expected 2 inbound rows, got %d" % len(normalized["inbounds"]))
    tags = [row["inbound_tag"] for row in normalized["inbounds"]]
    require(tags == [tag for tag, _ in lab.EXPECTED_TAGS],
            "inbound order/tags are %r, expected %r"
            % (tags, [tag for tag, _ in lab.EXPECTED_TAGS]))

    size = os.path.getsize(run.export_path)
    require(size <= MAX_EXPORT_BYTES,
            "export is %d bytes, over the %d-byte bound" % (size, MAX_EXPORT_BYTES))

    if os.name == "posix":
        info = os.stat(run.export_path)
        require(stat.S_IMODE(info.st_mode) == 0o640,
                "export mode is %o, expected 640" % stat.S_IMODE(info.st_mode))
        require(info.st_nlink == 1,
                "export is not a single-link regular file")
        dir_info = os.stat(run.export_dir)
        require(stat.S_IMODE(dir_info.st_mode) == 0o2750,
                "export directory mode is %o, expected 2750"
                % stat.S_IMODE(dir_info.st_mode))

    run.assert_privacy(document)

    # A core started with no --traffic-export-file must not touch the file at all:
    # disabled usage is the absence of a path, not a flag that turns a writer off.
    before = lab.sha256_file(run.export_path)
    run.stop_core()
    try:
        run.start_core_without_export()
        time.sleep(3.0)
        require(lab.sha256_file(run.export_path) == before,
                "a core with no export path rewrote the existing export")
    finally:
        run.stop_core()

    return {"export_bytes": size, "inbounds": tags,
            "sequence": normalized["sequence"],
            "source_epoch": normalized["source_epoch"]}


def stage_traffic_attribution(run: CoreLab) -> dict:
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    run.start_core()
    run.export(predicate=lambda doc: not doc["raw"]["monitor_stale"])

    # Concurrent, not sequential: both protocols carry traffic at the same time so a
    # cross-attribution bug cannot hide behind ordering.
    import threading
    results = {}

    def worker(protocol: str) -> None:
        try:
            down = run.fetch(protocol, 262144)
            up = run.upload(protocol, 131072)
            results[protocol] = (down, up)
        except BaseException as exc:  # noqa: BLE001 - reported, not swallowed
            results[protocol] = exc

    threads = [threading.Thread(target=worker, args=(name,))
               for name in ("reality", "hysteria2")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(180)
    for protocol, value in results.items():
        if isinstance(value, BaseException):
            raise value

    tag_of = {"reality": lab.REALITY_TAG, "hysteria2": lab.HYSTERIA2_TAG}
    for protocol, (down, up) in results.items():
        run.ledger.record(tag_of[protocol], "downlink", down, phase="main")
        run.ledger.record(tag_of[protocol], "uplink", up, phase="main")

    def settled(doc) -> bool:
        rows = doc["raw"]["inbounds"]
        for protocol in results:
            tag = tag_of[protocol]
            expected_down = run.ledger.expected(tag, "downlink")
            observed = lab.export_observed(doc, tag, "downlink")
            if observed is None or observed < expected_down:
                return False
        return True

    document = run.export(predicate=settled, timeout=60)
    rows = document["raw"]["inbounds"]

    evidence = {}
    for protocol, (down, up) in results.items():
        tag = tag_of[protocol]
        expected_down = run.ledger.expected(tag, "downlink")
        expected_up = run.ledger.expected(tag, "uplink")
        got_down = lab.export_observed(document, tag, "downlink")
        got_up = lab.export_observed(document, tag, "uplink")
        require(got_down is not None and got_up is not None,
                "%s reported unavailable counters after real traffic" % tag)
        # Lower bound: at least the measured payload, never wildly more. The upper
        # bound is what catches cross-attribution and double counting.
        require(got_down >= expected_down,
                "%s downlink %d < measured payload %d" % (tag, got_down, expected_down))
        require(got_down <= expected_down + lab.overhead_tolerance(expected_down),
                "%s downlink %d exceeds measured payload %d + tolerance"
                % (tag, got_down, expected_down))
        require(got_up >= expected_up,
                "%s uplink %d < measured payload %d" % (tag, got_up, expected_up))
        require(got_up <= expected_up + lab.overhead_tolerance(expected_up),
                "%s uplink %d exceeds measured payload %d + tolerance"
                % (tag, got_up, expected_up))
        evidence[tag] = {"measured_down": expected_down, "observed_down": got_down,
                         "measured_up": expected_up, "observed_up": got_up}

    require(document["raw"]["counter_scope"] == "observation_epoch",
            "counter_scope moved")
    require(document["raw"]["exactness"] == "lower_bound",
            "exactness moved")
    run.assert_privacy(document)
    return {"rows": evidence, "export_bytes": os.path.getsize(run.export_path)}


def stage_lifecycle(run: CoreLab) -> dict:
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    run.start_core()
    run.export(predicate=lambda doc: not doc["raw"]["monitor_stale"])

    # One connection, held open across two publications, then closed.
    #
    # The bytes come from a completed fetch (that is what "banked" means), but
    # `active_connections` can only be observed while a connection is actually
    # in flight -- a finished curl proves the opposite. The hold is therefore a
    # second, concurrent connection.
    first = run.fetch("reality", 65536)
    holder = run.hold_connection(10.0)
    try:
        open_doc = run.export(
            predicate=lambda doc: (doc["raw"]["active_connections"] or 0) >= 1,
            timeout=30)
        active = open_doc["raw"]["active_connections"]
        require(active is not None and active >= 1,
                "a held connection did not appear as active (got %r)" % (active,))
    finally:
        holder.terminate(10)

    closed_doc = run.export(
        predicate=lambda doc: doc["raw"]["active_connections"] == 0, timeout=45)
    banked = lab.export_observed(closed_doc, lab.REALITY_TAG, "downlink")
    require(banked is not None and banked >= first,
            "closing a connection lost its bytes: %r < %d" % (banked, first))

    # A second connection must ADD to the banked total, not replace it.
    second = run.fetch("reality", 65536)
    after = run.export(
        predicate=lambda doc: (lab.export_observed(doc, lab.REALITY_TAG,
                                                   "downlink") or 0) >= first + second,
        timeout=45)
    total = lab.export_observed(after, lab.REALITY_TAG, "downlink")
    require(total >= first + second,
            "a second connection did not add: %d < %d + %d" % (total, first, second))
    run.assert_privacy(after)
    return {"first": first, "second": second, "banked_total": total}


def stage_restart_epoch(run: CoreLab) -> dict:
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    run.start_core()
    before = run.export(predicate=lambda doc: not doc["raw"]["monitor_stale"])
    first_bytes = run.fetch("reality", 131072)
    run.export(predicate=lambda doc: (lab.export_observed(
        doc, lab.REALITY_TAG, "downlink") or 0) >= first_bytes, timeout=45)
    epoch_before = before["raw"]["source_epoch"]
    sequence_before = before["raw"]["sequence"]

    run.stop_core()
    # Stop does NOT remove the file -- that is the contract (the same one the Python
    # writer has): a consumer reading during a restart must see the last honest
    # document, not a hole. The REMOVAL belongs to the next process's Prepare, and
    # that is what the next assertion is about.
    require(os.path.exists(run.export_path),
            "stopping the core removed the export, which the contract does not do")

    run.start_core()
    # Prepare must delete the previous epoch's file BEFORE the first publication, so
    # there is no instant at which a dead epoch's document looks current.
    deadline = time.time() + 5.0
    saw_old_epoch_after_start = True
    while time.time() < deadline:
        try:
            with open(run.export_path, "rb") as handle:
                current = json.loads(handle.read().decode("utf-8"))
        except (OSError, ValueError):
            # Absent or mid-replace: both are acceptable, and both mean the old
            # document is gone.
            saw_old_epoch_after_start = False
            break
        if current.get("source_epoch") != epoch_before:
            saw_old_epoch_after_start = False
            break
        time.sleep(0.02)
    require(not saw_old_epoch_after_start,
            "the previous epoch's export survived the restart's Prepare")

    after = run.export(timeout=45)
    epoch_after = after["raw"]["source_epoch"]
    require(epoch_after != epoch_before,
            "restart reused source_epoch %r" % (epoch_before,))
    require(lab.SOURCE_EPOCH_RE.match(epoch_after),
            "source_epoch %r is not 32 lowercase hex" % (epoch_after,))
    require(after["raw"]["sequence"] < sequence_before or
            after["raw"]["sequence"] == 0,
            "sequence %r did not restart for the new epoch"
            % (after["raw"]["sequence"],))

    # No cross-epoch splice, stated precisely: the new epoch may legitimately
    # re-observe the SAME cumulative totals, because sing-box's own counters did not
    # restart -- only the monitor's epoch did. So this is an upper bound against a
    # fabricated total, not proof of non-splice; the non-splice proof is the epoch
    # change, the sequence restart and the file removal asserted above.
    fresh = run.export(predicate=lambda doc: not doc["raw"]["monitor_stale"],
                       timeout=60)
    carried = lab.export_observed(fresh, lab.REALITY_TAG, "downlink")
    require(carried is None or carried < first_bytes + 1024,
            "the new epoch reported %r, more than the %d bytes sing-box had counted "
            "before the restart -- a total was fabricated across the boundary"
            % (carried, first_bytes))
    run.assert_privacy(fresh)
    return {"epoch_before": epoch_before, "epoch_after": epoch_after,
            "old_file_removed": True, "carried": carried}


def stage_stale(run: CoreLab) -> dict:
    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    run.start_core()
    run.export(predicate=lambda doc: not doc["raw"]["monitor_stale"])
    down = run.fetch("reality", 131072)
    settled = run.export(predicate=lambda doc: (lab.export_observed(
        doc, lab.REALITY_TAG, "downlink") or 0) >= down, timeout=45)
    before_bytes = lab.export_observed(settled, lab.REALITY_TAG, "downlink")

    run.server.terminate(10)
    stale = run.export(
        predicate=lambda doc: doc["raw"]["monitor_stale"], timeout=60)
    require(stale["raw"]["monitor_stale"] is True,
            "stopping sing-box did not mark the export stale")
    # The oracle's rule (collector.py export_traffic docstring) has two halves, and
    # both are asserted here because asserting only "something is not fresh" would
    # pass for a document that also invented an unavailable row:
    #   * an inbound that WAS observed keeps its counters and degrades to "partial";
    #   * an inbound that was NEVER observed is omitted while stale, because a stale
    #     monitor cannot vouch for an "unavailable" reading either -- the consumer
    #     fills the missing expected tag as unavailable.
    qualities = {row["inbound_tag"]: row["quality"]
                 for row in stale["raw"]["inbounds"]}
    require(qualities.get(lab.REALITY_TAG) == "partial",
            "the observed inbound must degrade to quality=partial while stale, got %r"
            % (qualities,))
    require(lab.HYSTERIA2_TAG not in qualities,
            "a stale export listed a never-observed inbound; the contract says to "
            "omit it so the consumer fills it as unavailable: %r" % (qualities,))

    # The known bytes must NOT be reset to zero: "we cannot see it any more" is not
    # "nothing happened".
    stale_bytes = lab.export_observed(stale, lab.REALITY_TAG, "downlink")
    if stale_bytes is not None:
        require(stale_bytes >= before_bytes,
                "stale downgrade reduced the observed total %d -> %d"
                % (before_bytes, stale_bytes))

    run.start_singbox()
    recovered = run.export(
        predicate=lambda doc: not doc["raw"]["monitor_stale"], timeout=90)
    recovered_bytes = lab.export_observed(recovered, lab.REALITY_TAG,
                                          "downlink")
    require(recovered_bytes is not None,
            "recovery left the counters unavailable")
    require(recovered_bytes >= before_bytes,
            "recovery reported %d, less than the %d seen before the outage"
            % (recovered_bytes, before_bytes))
    run.assert_privacy(recovered)
    return {"before": before_bytes, "stale": stale_bytes,
            "recovered": recovered_bytes, "stale_quality": qualities}


def stage_agent_smoke(run: CoreLab) -> dict:
    if not run.args.agent_bin:
        raise lab.LabSkipped(
            "core-agent-smoke needs --agent-bin (the shipped um-agent binary); "
            "skipped rather than reported as a pass")
    if not os.path.isfile(run.args.agent_bin):
        raise lab.LabSkipped("--agent-bin points at a missing file")

    run.start_fixtures()
    run.start_singbox()
    run.start_clients()
    run.start_core()
    run.export(predicate=lambda doc: not doc["raw"]["monitor_stale"])
    down = run.fetch("reality", 131072)
    settled = run.export(predicate=lambda doc: (lab.export_observed(
        doc, lab.REALITY_TAG, "downlink") or 0) >= down, timeout=45)
    published_epoch = settled["raw"]["source_epoch"]

    info = os.stat(run.export_path)
    require(info.st_uid != 0,
            "the export is owned by root, which the agent refuses by design")
    # `diagnose-export` is the shipped consumer's own fail-closed read of the file:
    # path shape, then owner/group/mode authorization, then the rev-7 parse. It
    # prints one payload-free JSON object and exits 0 only for ok/disabled. Using
    # it (rather than a re-parse here) is what makes this a compatibility statement
    # about the consumer instead of about the lab.
    status = lab.run_capture([
        run.args.agent_bin, "diagnose-export",
        "--monitor-export-file", run.export_path,
        "--monitor-export-owner-uid", str(info.st_uid),
        "--monitor-export-group-gid", str(info.st_gid),
        "--monitor-export-mode", "0%o" % stat.S_IMODE(info.st_mode),
    ], timeout=120)
    require(status.returncode == 0,
            "the shipped agent rejected the Go-produced export (exit %d): %s"
            % (status.returncode, (status.stderr or status.stdout)[-1500:]))
    diagnosis = json.loads(status.stdout)
    require(diagnosis.get("code") == "ok",
            "the agent did not report the export as ok: %r" % (diagnosis,))
    require(diagnosis.get("inbounds") == len(lab.EXPECTED_TAGS),
            "the agent read %r inbounds, expected %d"
            % (diagnosis.get("inbounds"), len(lab.EXPECTED_TAGS)))
    require(diagnosis.get("source_epoch") == published_epoch,
            "the agent read a different source_epoch than the core published")
    return {"agent_diagnosis": diagnosis,
            "agent_returncode": status.returncode}


STAGE_FUNCS = {
    "core-export-fresh": stage_export_fresh,
    "core-traffic-attribution": stage_traffic_attribution,
    "core-lifecycle": stage_lifecycle,
    "core-restart-epoch": stage_restart_epoch,
    "core-stale": stage_stale,
    "core-agent-smoke": stage_agent_smoke,
}


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    if args.list_stages:
        for name, text in STAGES:
            print("%-26s %s" % (name, text))
        return 0
    if args.self_check:
        return self_check()

    stages = selected_stages(args.stages)
    run = CoreLab(args)
    results: list[dict] = []
    failures = 0
    try:
        run.prepare()
        for name, text in stages:
            started = time.time()
            print("\n=== %s: %s" % (name, text), flush=True)
            try:
                detail = STAGE_FUNCS[name](run)
                outcome = "PASS"
            except lab.LabSkipped as exc:
                detail, outcome = {"skipped": str(exc)}, "SKIP"
            except (LabFailure, lab.LabAssertionFailed, lab.ExportValidationError,
                    lab.LabError, AssertionError) as exc:
                detail, outcome = {"error": str(exc)[:4000]}, "FAIL"
                failures += 1
            except Exception as exc:  # noqa: BLE001
                # A defect in the LAB itself must not take the run down: a crash here
                # once produced a NameError that skipped the remaining stages and left
                # no per-stage verdict at all. It is still a failure, and it is
                # reported with its type so it cannot be mistaken for a product bug.
                detail = {"error": "%s: %s" % (type(exc).__name__, exc),
                          "traceback": traceback.format_exc()[-2000:]}
                outcome = "FAIL"
                failures += 1
            elapsed = round(time.time() - started, 1)
            print("--- %s %s (%.1fs)" % (name, outcome, elapsed), flush=True)
            if outcome != "PASS":
                print(json.dumps(detail, indent=2, sort_keys=True)[:4000], flush=True)
            results.append({"stage": name, "outcome": outcome,
                            "seconds": elapsed, "detail": detail})
            # A stage that leaves a wedged process would poison every later stage.
            # The fixtures and sing-box are torn down too: they hold fixed ports, and
            # leaving them up turned stage 1's failure into stage 2's "address in use".
            run.stop_runtime()
    finally:
        report = {
            "lab": "um-g2a-monitor-core",
            "generated_at": int(time.time()),
            "singbox_version": lab.PINNED_SINGBOX_VERSION,
            "core_bin": os.path.basename(getattr(run, "core_bin", "") or ""),
            "stages": results,
            "outcome": "FAIL" if failures else "PASS",
        }
        path = os.path.join(run.artifacts, "go-monitor-core-lab-report.json")
        lab.write_json(path, report, 0o644)
        print("\nreport: %s" % path, flush=True)
        run.cleanup()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
