#!/usr/bin/env python3
"""Generate the wire-format differential corpus.

Each case is a hex payload plus what the PYTHON decoder says about it. The Go
test decodes the same bytes and must produce the same document. Nothing here is
imported by the product.

The comparison document is deliberately behaviour-shaped rather than
message-shaped:

  * byte counters appear ONLY when the field was on the wire, because the
    tracker's "authoritative totals vs delta" decision is a presence test --
    an absent uplinkTotal and a present uplinkTotal of 0 are different facts;
  * strings always appear with "" for absent, because the tracker only ever
    tests them for emptiness, so presence carries no information there;
  * fields this monitor does not model (ipVersion, domain, protocol, ...) are
    omitted from both sides.

Usage: python3 gen_wirecases.py > wirecases.json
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

from api_bridge import proto_wire  # noqa: E402


def varint(value):
    return proto_wire.encode_varint(value)


def lenfield(number, payload):
    return proto_wire.encode_length_delimited(number, payload)


def varfield(number, value):
    return proto_wire.encode_varint_field(number, value)


def enc(value):
    """Bytes pass through untouched so a case can carry deliberately invalid UTF-8."""
    return value if isinstance(value, (bytes, bytearray)) else value.encode("utf-8")


def connection(**fields):
    out = b""
    for number, key in ((1, "id"), (2, "inbound"), (3, "inbound_type"),
                        (5, "network"), (6, "source"), (7, "destination"),
                        (10, "user")):
        if key in fields:
            out += lenfield(number, enc(fields[key]))
    for number, key in ((12, "created_at"), (13, "closed_at"),
                        (16, "uplink_total"), (17, "downlink_total")):
        if key in fields:
            out += varfield(number, fields[key])
    return out


def event(type_number, cid=None, conn=None, up=None, down=None, closed_at=None):
    out = varfield(1, type_number)
    if cid is not None:
        out += lenfield(2, cid.encode("utf-8"))
    if conn is not None:
        out += lenfield(3, conn)
    if up is not None:
        out += varfield(4, up)
    if down is not None:
        out += varfield(5, down)
    if closed_at is not None:
        out += varfield(6, closed_at)
    return out


def batch(events, reset=False):
    out = b""
    for ev in events:
        out += lenfield(1, ev)
    if reset:
        out += varfield(2, 1)
    return out


def shape(payload):
    """What the Go decoder must reproduce, derived from the Python decoder."""
    decoded = proto_wire.decode_connection_events(payload)
    out = {"reset": bool(decoded["reset"]), "events": []}
    for ev in decoded["events"]:
        conn = ev["connection"]
        row = {
            "type": ev["type"],
            "id": ev["id"],
            "uplink_delta": int(ev["uplink_delta"]),
            "downlink_delta": int(ev["downlink_delta"]),
            "closed_at": int(ev["closed_at"]),
            "connection": None,
        }
        if conn is not None:
            shaped = {
                "id": conn.get("id", ""),
                "inbound": conn.get("inbound", ""),
                "inbound_type": conn.get("inbound_type", ""),
                "network": conn.get("network", ""),
                "source": conn.get("source", ""),
                "destination": conn.get("destination", ""),
                "user": conn.get("user", ""),
                "created_at": int(conn.get("created_at", 0)),
                "closed_at": int(conn.get("closed_at", 0)),
            }
            if "uplink_total" in conn:
                shaped["uplink_total"] = int(conn["uplink_total"])
            if "downlink_total" in conn:
                shaped["downlink_total"] = int(conn["downlink_total"])
            row["connection"] = shaped
        out["events"].append(row)
    return out


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


CASES = []


def case(name, payload, note=""):
    entry = {"name": name, "hex": payload.hex(), "note": note}
    try:
        entry["decoded"] = shape(payload)
    except Exception as exc:  # noqa: BLE001 -- the point is to record the failure
        entry["error"] = "%s: %s" % (type(exc).__name__, exc)
    CASES.append(entry)


# -- well-formed batches -------------------------------------------------------

case("reset-two-actives-and-a-closed", batch([
    event(0, "r1", connection(id="r1", user="vmix-01", inbound="vless-in",
                              inbound_type="vless", network="tcp",
                              source="203.0.113.9:51000",
                              destination="example.com:443",
                              created_at=1757000000000,
                              uplink_total=1000, downlink_total=2000)),
    event(0, "h1", connection(id="h1", user="vmix-01", inbound="hy2-in",
                              inbound_type="hysteria2", network="udp",
                              source="203.0.113.9:51001",
                              destination="example.com:443",
                              created_at=1757000001000,
                              uplink_total=5, downlink_total=10)),
    event(0, "c9", connection(id="c9", user="legacy", inbound="hy2-in",
                              created_at=1756999000000, closed_at=1757000000500,
                              uplink_total=500, downlink_total=700)),
], reset=True), "the first message of every subscription")

case("update-deltas-only", batch([event(1, "r1", up=300, down=700)]),
     "the normal UPDATE ticker carries no Connection object")

case("update-zero-deltas", batch([event(1, "r1", up=0, down=0)]),
     "UPDATE(0,0) means traffic stopped; it is still a sample")

case("update-with-authoritative-totals", batch([
    event(1, "r1", conn=connection(id="r1", user="vmix-01", inbound="vless-in",
                                   created_at=1757000000000,
                                   uplink_total=5000, downlink_total=9000)),
]), "a Connection inside an UPDATE REPLACES the totals")

case("update-with-uplink-total-only", batch([
    event(1, "h1", conn=connection(id="h1", user="vmix-01", inbound="hy2-in",
                                   uplink_total=777)),
]), "only the direction that was carried may be replaced")

case("update-with-zero-authoritative-total", batch([
    event(1, "h1", conn=connection(id="h1", user="vmix-01", inbound="hy2-in",
                                   uplink_total=0, downlink_total=0)),
]), "an authoritative 0 is not the same as an absent field")

case("closed-with-final-connection", batch([
    event(2, "r1", conn=connection(id="r1", user="vmix-01", inbound="vless-in",
                                   uplink_total=6000, downlink_total=10000),
          closed_at=1757000026000),
]), "CLOSED normally carries the final totals")

case("closed-without-connection", batch([event(2, "r1", closed_at=1757000026000)]),
     "CLOSED may carry only id + closedAt")

case("unknown-event-type", batch([event(5, "x", up=1, down=2)]),
     "an enum this build does not know must be named, not coerced to NEW")

case("empty-message", b"", "an empty batch is a heartbeat, not an error")

case("unknown-fields-are-skipped", batch([
    event(0, "r1", connection(id="r1", user="vmix-01", inbound="vless-in")) + varfield(99, 1234),
]) + lenfield(7, b"ignored"), "a newer sing-box may add fields")

case("unmodelled-connection-fields", batch([
    event(0, "r1", connection(id="r1", user="vmix-01", inbound="vless-in") +
          varfield(4, 4) +                      # ipVersion
          lenfield(8, b"example.com") +         # domain
          lenfield(9, b"tls") +                 # protocol
          lenfield(11, b"direct") +             # fromOutbound
          varfield(14, 111) + varfield(15, 222)),  # per-connection uplink/downlink
]), "the model keeps totals, not the per-tick fields")

case("invalid-utf8-in-string", batch([
    event(0, "r1", connection(id="r1", user="vmix-01", inbound=b"vless-\xff-in")),
]), "invalid UTF-8 is replaced per byte, as the oracle does")

case("multi-byte-varint-totals", batch([
    event(0, "r1", connection(id="r1", user="vmix-01", inbound="vless-in",
                              uplink_total=9007199254740991,
                              downlink_total=9223372036854775807)),
]), "counters are int64; the export is what bounds them, not the decoder")

# -- malformed payloads --------------------------------------------------------

case("truncated-varint", b"\x08", "a varint that never terminates")
case("varint-too-long", b"\x08" + b"\x80" * 11, "more than ten groups")
case("length-overrun", b"\x0a\xff\x01\x00", "a length-delimited field past the end")
case("truncated-fixed64", b"\x09\x00\x00", "fixed64 with two bytes present")
case("truncated-fixed32", b"\x0d\x00", "fixed32 with one byte present")
case("unsupported-wire-type", b"\x0b", "wire type 3 (group start) is not supported")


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
        "generator": "monitor-v2/api_bridge/proto_wire.py",
        "cases": CASES,
    }
    emit(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
