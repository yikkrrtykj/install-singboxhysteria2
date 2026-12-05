#!/usr/bin/env python3
"""Differential oracle driver for the Go lifecycle tracker.

The Python runtime in monitor-v2/collector.py is the product's behaviour today,
so it is the oracle -- not a hand-written expectation table. This script replays
testdata/corpus.json through the REAL collector.Tracker and prints the canonical
JSON of every snapshot, using exactly the encoder settings the export path uses
(sort_keys=True, separators=(",", ":"), ensure_ascii=True).

Usage:
    python3 oracle.py                 # print the oracle document to stdout
    python3 oracle.py --write-golden  # rewrite testdata/snapshots.golden.json

The document also records the SHA-256 of collector.py, so a stale golden cannot
pass silently: the Go test compares that hash against the working tree.

Nothing here is imported by the product. It exists only to keep the Go port
honest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
MONITOR = os.path.join(REPO, "monitor-v2")
CORPUS = os.path.join(HERE, "corpus.json")
GOLDEN = os.path.join(HERE, "snapshots.golden.json")

if MONITOR not in sys.path:
    sys.path.insert(0, MONITOR)

import collector  # noqa: E402  (path must be set first)


def canonical(value):
    """The one serialisation both runtimes must agree on, byte for byte."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_of(path):
    """SHA-256 of the oracle source's LOGICAL bytes.

    CRLF is folded to LF before hashing: a checkout with core.autocrlf=true turns
    the committed LF blob into a CRLF working tree, and the digest must describe
    the oracle rather than the developer's git configuration. The Go verifier
    applies the same rule (internal/monitorcore/internal/corpusdigest).
    """
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read().replace(b"\r\n", b"\n")).hexdigest()


def replay(corpus):
    tracker = collector.Tracker(
        closed_ttl=corpus["closed_ttl"],
        interval=corpus["interval"],
        banked_id_cap=corpus["banked_cap"],
    )
    snapshots = []
    for step in corpus["steps"]:
        tracker.apply_batch(step["batch"], step["now"])
        snapshots.append({
            "name": step["name"],
            "now": step["now"],
            "canonical": canonical(tracker.snapshot(step["now"])),
        })
    return snapshots


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-golden", action="store_true")
    args = parser.parse_args()

    with open(CORPUS, "r", encoding="utf-8") as handle:
        corpus = json.load(handle)

    document = {
        "oracle": {
            "runtime": "monitor-v2/collector.py",
            "collector_sha256": sha256_of(os.path.join(MONITOR, "collector.py")),
            "python": "%d.%d" % sys.version_info[:2],
        },
        "snapshots": replay(corpus),
    }
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"

    if args.write_golden:
        with open(GOLDEN, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        sys.stderr.write("wrote %s (%d snapshots)\n" % (GOLDEN, len(document["snapshots"])))
        return 0

    # LF bytes, not text mode: Windows would translate "\n" to "\r\n" and the
    # comparison with the LF golden would fail on the machine that generated it.
    sys.stdout.buffer.write(text.encode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
