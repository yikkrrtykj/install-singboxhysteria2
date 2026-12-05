#!/usr/bin/env python3
"""Generate the export-document differential corpus.

Each case is a projection plus what the PYTHON contract says about it: either the
exact published bytes, or the reason it is refused. The Go implementation must
agree on every case, including the refusals -- a document the consumer would
reject must never be written, so "both refuse" is as important as "both agree".

A fixed source_epoch, sequence and generated_at are used so the two runtimes can
produce byte-identical documents; nothing here is random.

Usage: python3 gen_exportcases.py > exportcases.json
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
MONITOR = os.path.join(REPO, "monitor-v2")
if MONITOR not in sys.path:
    sys.path.insert(0, MONITOR)

from export.contract import (TrafficExportDocumentError,  # noqa: E402
                             build_document)
from export.writer import encode_document  # noqa: E402

EPOCH = "0123456789abcdef0123456789abcdef"
GENERATED_AT = 1757000030


def row(tag, kind, up, down, up_rate, down_rate, active, observed_at, quality):
    return {
        "inbound_tag": tag,
        "kind": kind,
        "observed_uplink_bytes": up,
        "observed_downlink_bytes": down,
        "uplink_observed_rate_bps": up_rate,
        "downlink_observed_rate_bps": down_rate,
        "active_connections": active,
        "observed_at": observed_at,
        "quality": quality,
    }


def projection(observed_at=1757000029, stale=False, last_success=1757000028,
               active=0, window=None, rows=()):
    return {
        "observed_at": observed_at,
        "monitor_stale": stale,
        "monitor_last_success_at": last_success,
        "active_connections": active,
        "rate_window_seconds": window,
        "inbounds": list(rows),
    }


CASES = []


def case(name, proj, sequence=0, generated_at=GENERATED_AT, note=""):
    entry = {
        "name": name,
        "note": note,
        "sequence": sequence,
        "generated_at": generated_at,
        "projection": proj,
    }
    try:
        document = build_document(proj, source_epoch=EPOCH,
                                  sequence=sequence, generated_at=generated_at)
        entry["document"] = encode_document(document).decode("utf-8")
    except TrafficExportDocumentError as exc:
        entry["error"] = str(exc)
    CASES.append(entry)


# -- published documents -------------------------------------------------------

case("lower-bound-two-inbounds", projection(
    active=3,
    rows=[
        row("vless-in", "reality", 1000, 2000, None, None, 2, 1757000029, "lower_bound"),
        row("hy2-in", "hysteria2", 5, 10, None, None, 1, 1757000029, "lower_bound"),
    ]), note="the normal case: exact counters, no rates")

case("with-observed-rates", projection(
    active=1, window=2.0,
    rows=[row("vless-in", "reality", 1000, 2000, 150.0, 350.0, 1, 1757000029, "lower_bound")]),
    note="observed rates require their window")

case("partial-one-counter-null", projection(
    active=1,
    rows=[row("vless-in", "reality", None, 2000, None, None, 1, 1757000029, "partial")]),
    note="a counter outside the safe integer range is withheld, never clamped")

case("unavailable-row", projection(
    active=0,
    rows=[row("hy2-in", "hysteria2", None, None, None, None, 0, 1757000029, "unavailable")]),
    note="a configured inbound that never produced traffic")

case("stale-monitor-partial-rows", projection(
    stale=True, last_success=1757000028, active=2,
    rows=[row("vless-in", "reality", 1000, 2000, None, None, 2, 1757000029, "partial")]),
    note="a stale monitor keeps counters but drops rates")

case("stale-monitor-omits-unobserved-tag", projection(
    stale=True, last_success=1757000028, active=0, rows=[]),
    note="the producer omits unobserved tags while stale; the consumer fills them")

case("observed-at-clamped-to-generated-at", projection(
    observed_at=1757000099, active=1,
    rows=[row("vless-in", "reality", 1, 2, None, None, 1, 1757000099, "lower_bound")]),
    note="a synthetic clock can invert the timestamps; clamp, do not publish")

case("last-success-clamped-to-generated-at", projection(
    last_success=1757000099, active=1,
    rows=[row("vless-in", "reality", 1, 2, None, None, 1, 1757000029, "lower_bound")]),
    note="a future last-success is refused by the consumer; clamp it")

case("zero-counters-are-published", projection(
    active=1,
    rows=[row("vless-in", "reality", 0, 0, None, None, 1, 1757000029, "lower_bound")]),
    note="an authoritative zero is data, not absence")

case("max-safe-integer", projection(
    active=1,
    rows=[row("vless-in", "reality", 9007199254740991, 9007199254740991,
              None, None, 1, 1757000029, "lower_bound")]),
    note="the largest exactly representable counter must still be published")

# -- refusals -----------------------------------------------------------------

case("non-stale-without-last-success", projection(
    stale=False, last_success=None, active=0, rows=[]),
    note="a monitor that never succeeded cannot claim freshness")

case("rates-without-window", projection(
    active=1, window=None,
    rows=[row("vless-in", "reality", 1, 2, 10.0, 20.0, 1, 1757000029, "lower_bound")]),
    note="the consumer refuses observed rates without their window")

case("total-below-row-sum", projection(
    active=1,
    rows=[row("vless-in", "reality", 1, 2, None, None, 3, 1757000029, "lower_bound")]),
    note="the consumer refuses a total that does not cover its rows")

case("lower-bound-while-stale", projection(
    stale=True, last_success=1757000028, active=1,
    rows=[row("vless-in", "reality", 1, 2, None, None, 1, 1757000029, "lower_bound")]),
    note="a stale export may only claim partial")

case("unavailable-with-counters", projection(
    active=1,
    rows=[row("vless-in", "reality", 1, 2, None, None, 1, 1757000029, "unavailable")]),
    note="unavailable means the counters are unknown")

case("partial-with-nothing-observed", projection(
    active=1,
    rows=[row("vless-in", "reality", None, None, None, None, 1, 1757000029, "partial")]),
    note="partial must carry at least one observed value")

case("duplicate-tag", projection(
    active=2,
    rows=[row("vless-in", "reality", 1, 2, None, None, 1, 1757000029, "lower_bound"),
          row("vless-in", "reality", 3, 4, None, None, 1, 1757000029, "lower_bound")]),
    note="one inbound may not be declared twice")

case("invalid-kind", projection(
    active=1,
    rows=[row("vless-in", "vless", 1, 2, None, None, 1, 1757000029, "lower_bound")]),
    note="the kind enum is frozen")

case("invalid-tag", projection(
    active=1,
    rows=[row("vless in", "reality", 1, 2, None, None, 1, 1757000029, "lower_bound")]),
    note="the tag grammar rejects whitespace")

case("rate-above-bound", projection(
    active=1, window=2.0,
    rows=[row("vless-in", "reality", 1, 2, 1e13, None, 1, 1757000029, "lower_bound")]),
    note="rates are bounded so a buggy projection cannot publish nonsense")

case("window-above-bound", projection(
    active=1, window=7200.0,
    rows=[row("vless-in", "reality", 1, 2, None, None, 1, 1757000029, "lower_bound")]),
    note="the window is bounded too")

case("too-many-inbounds", projection(
    active=9,
    rows=[row("in-%d" % i, "other", 1, 2, None, None, 1, 1757000029, "lower_bound")
          for i in range(9)]),
    note="at most eight operator inbounds")


def source_digest(path):
    """SHA-256 of the oracle source's LOGICAL bytes.

    A checkout can rewrite line endings -- core.autocrlf turns the committed LF
    blob into a CRLF working tree -- so hashing raw bytes would make the recorded
    digest a property of the developer's git configuration rather than a property
    of the oracle. CRLF is folded to LF first. The Go verifier applies the same
    rule (internal/monitorcore/internal/corpusdigest), so the two cannot drift.
    """
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read().replace(b"\r\n", b"\n")).hexdigest()


def emit(text):
    """Write the corpus as LF bytes on every platform.

    sys.stdout is in text mode, so Windows would translate "\n" to "\r\n" and
    the golden would stop being byte-identical to the one CI produces.
    """
    sys.stdout.buffer.write(text.encode("ascii") + b"\n")


def main():
    document = {
        "source_epoch": EPOCH,
        "generator": "monitor-v2/export/{contract,writer}.py",
        "cases": CASES,
    }
    emit(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
