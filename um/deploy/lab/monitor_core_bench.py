#!/usr/bin/env python3
"""UM-G2-A §15 — the Python half of the performance baseline.

Runs the SAME workload as `um/cmd/um-monitor-bench` against `monitor-v2`'s own
`Tracker` and export contract, on the same machine, and prints the same JSON shape so
the two can be compared line by line.

Why this file exists at all: a Go benchmark on its own says nothing about the port.
The only claim worth making is "for the same 5,200 events, on the same host, Go costs
X and Python costs Y", and that claim needs both sides measured under the same
conditions -- same workload generator, same repetition policy, same phases.

What is deliberately NOT done here, because each of them would buy a fake win:

  * the workload is not shortened or sampled;
  * the retention window is not reduced;
  * validation is not skipped (the export document is built through the real
    `build_document`, which validates every field);
  * nothing is cached between phases.

Usage:

    python3 um/deploy/lab/monitor_core_bench.py [--connections N] [--updates N]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

try:  # POSIX only; a Windows run reports no RSS rather than a made-up number.
    import resource
except ImportError:  # pragma: no cover - platform gate
    resource = None

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "monitor-v2"))

from collector import Tracker  # noqa: E402
from export import contract as export_contract  # noqa: E402
from export.writer import encode_document  # noqa: E402

BASE_EPOCH = 1757000000.0
INBOUNDS = (("vless-in", "reality"), ("hy2-in", "hysteria2"))
SOURCE_EPOCH = "0123456789abcdef0123456789abcdef"
TARGET_SECONDS = 0.05


def connection_id(index: int) -> str:
    return "%08x" % (index + 1)


def device_of(index: int) -> str:
    return "device-%02d" % (index % 8)


def inbound_of(index: int) -> str:
    return "vless-in" if index % 2 == 0 else "hy2-in"


def kind_of(index: int) -> str:
    return "reality" if index % 2 == 0 else "hysteria2"


def workload(connections: int, updates: int) -> list:
    """The same deterministic event stream the Go benchmark builds."""
    batches = []
    created_ms = int(BASE_EPOCH * 1000)
    batches.append({"events": [{
        "type": "NEW",
        "id": connection_id(index),
        "connection": {
            "id": connection_id(index),
            "user": device_of(index),
            "inbound": inbound_of(index),
            "inbound_type": kind_of(index),
            "network": "tcp",
            "source": "192.0.2.10:40000",
            "destination": "198.51.100.7:443",
            "created_at": created_ms,
        },
    } for index in range(connections)], "reset": False})

    for round_index in range(1, updates + 1):
        total = round_index * 4096
        batches.append({"events": [{
            "type": "UPDATE",
            "id": connection_id(index),
            "connection": {
                "id": connection_id(index),
                "user": device_of(index),
                "inbound": inbound_of(index),
                "inbound_type": kind_of(index),
                "uplink_total": total,
                "downlink_total": total * 4,
            },
        } for index in range(connections)], "reset": False})
    return batches


def calibrate(operation) -> int:
    """Nanoseconds per operation, repeating until the measurement spans real time."""
    iterations = 1
    while True:
        start = time.perf_counter()
        for _ in range(iterations):
            operation()
        elapsed = time.perf_counter() - start
        if elapsed >= TARGET_SECONDS or iterations >= 1 << 20:
            if elapsed <= 0:
                return 0
            return int(elapsed * 1e9 / iterations)
        iterations *= 4


def measure(connections: int, updates: int) -> dict:
    batches = workload(connections, updates)
    events = sum(len(batch["events"]) for batch in batches)

    def apply_once() -> None:
        tracker = Tracker()
        for index, batch in enumerate(batches):
            tracker.apply_batch(batch, BASE_EPOCH + index * 0.5)

    apply_nanos = calibrate(apply_once)

    tracker = Tracker()
    for index, batch in enumerate(batches):
        tracker.apply_batch(batch, BASE_EPOCH + index * 0.5)
    now = BASE_EPOCH + len(batches) * 0.5 + 1

    holder = {}

    def snapshot_once() -> None:
        holder["raw"] = json.dumps(tracker.snapshot(now))

    snapshot_nanos = calibrate(snapshot_once)

    sequence = [0]

    def export_once() -> None:
        projection = tracker.export_traffic(
            now, list(INBOUNDS), monitor_stale=False,
            monitor_last_success_at=now)
        document = export_contract.build_document(
            projection, source_epoch=SOURCE_EPOCH, sequence=sequence[0],
            generated_at=int(now))
        # The REAL serializer, not json.dumps: encode_document sorts keys and
        # appends the newline, so the byte count below is comparable with Go's
        # EncodeDocument output rather than merely similar to it.
        holder["export"] = encode_document(document)
        sequence[0] += 1

    export_nanos = calibrate(export_once)

    return {
        "runtime": "python",
        "connections": connections,
        "updates_per_connection": updates,
        "events": events,
        "apply_ms": apply_nanos / 1e6,
        "events_per_sec": (events / (apply_nanos / 1e9)) if apply_nanos else 0.0,
        "snapshot_us": snapshot_nanos / 1e3,
        "snapshot_bytes": len(holder["raw"].encode("utf-8")),
        "export_document_us": export_nanos / 1e3,
        "export_bytes": len(holder["export"]),
        "rss_kb": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                   if resource is not None else 0),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Python half of the UM-G2-A baseline")
    parser.add_argument("--connections", type=int, default=200)
    parser.add_argument("--updates", type=int, default=25)
    args = parser.parse_args(argv)
    if args.connections <= 0 or args.updates <= 0:
        parser.error("sizes must be positive")
    print(json.dumps(measure(args.connections, args.updates)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
