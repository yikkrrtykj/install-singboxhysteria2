"""Generate the probe differential corpus by running the REAL oracle.

Every expectation is the shipped `diagnostics.network_probes` /
`diagnostics.probe_scheduler` answer, not a transcription of what this port's
author believed. The golden records the sha256 of both sources so the Go side can
refuse a stale corpus instead of comparing against a stale answer.

    python gen_probecases.py > probecases.json
"""

import hashlib
import ipaddress
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "monitor-v2"))

from diagnostics import network_probes as engine          # noqa: E402
from diagnostics import probe_scheduler as scheduler      # noqa: E402

SOURCES = ["diagnostics/network_probes.py", "diagnostics/probe_scheduler.py"]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


# ---------------------------------------------------------------------------
# the egress-address gate
# ---------------------------------------------------------------------------

IPS = [
    # Ordinary public addresses, one per family and one per major allocation.
    "1.1.1.1", "8.8.8.8", "9.9.9.9", "93.184.216.34", "203.0.114.1",
    "172.15.255.255", "172.32.0.1", "11.0.0.1", "100.63.255.255", "100.128.0.1",
    "169.253.255.255", "169.255.0.1", "192.0.1.1", "192.0.3.1", "192.88.99.1",
    "198.17.255.255", "198.20.0.1", "198.51.99.255", "198.51.101.1",
    "203.0.112.255", "203.0.114.0", "223.255.255.255",
    # IPv4 special purpose.
    "0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1",
    "100.127.255.255", "127.0.0.1", "127.255.255.255", "169.254.0.1",
    "172.16.0.1", "172.31.255.255", "192.0.0.0", "192.0.0.1", "192.0.0.170",
    "192.0.0.255", "192.0.2.1", "192.168.0.1", "192.168.255.255",
    "198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1",
    "224.0.0.1", "224.0.0.251", "239.255.255.255", "240.0.0.1",
    "250.1.2.3", "255.255.255.254", "255.255.255.255",
    # IPv6.
    "::", "::1", "::2", "64:ff9b::1.2.3.4", "64:ff9b:1::1", "100::1",
    "2001::1", "2001:db8::1", "2001:db8:ffff::1", "2001:4860:4860::8888",
    "2002::1", "2606:4700::1111", "2a00:1450:4001::1", "fc00::1", "fd00::1",
    "fe80::1", "febf::1", "fec0::1", "ff02::1", "ff0e::1",
    "::ffff:1.2.3.4", "::ffff:10.0.0.1", "::ffff:0:1.2.3.4",
    "2001:20::1", "3fff::1", "5f00::1",
    # Not addresses at all.
    "", " ", "not-an-ip", "1.2.3", "1.2.3.4.5", "1.2.3.4 ", " 1.2.3.4",
    "01.02.03.04", "1.2.3.4/24", "::1%eth0", "1.2.3.4\n", "０.１.２.３",
    "1.2.3.256", "0x1.2.3.4",
]


def _tables(cls):
    """The exact address-space tables ipaddress consults, as prefixes."""
    consts = cls._constants
    out = {}
    for name in ("_private_networks", "_private_networks_exceptions",
                 "_public_network"):
        value = getattr(consts, name, ())
        if not isinstance(value, (list, tuple)):
            value = (value,)
        out[name.lstrip("_")] = [str(item) for item in value]
    return out


def _scan(network, step):
    """Judged addresses inside `network`, one per `step` block, compactly.

    Only the non-global ones are recorded in full: a gate that wrongly ACCEPTS a
    private address is the dangerous direction, and it shows up as a member missing
    from this list. The totals pin the other direction (nothing global may be
    rejected) without a megabyte of `true`s.
    """
    global_count = 0
    non_global = []
    for block in network.subnets(new_prefix=step):
        address = block.network_address
        if ipaddress.ip_address(address).is_global:
            global_count += 1
        else:
            non_global.append(str(address))
    return {"network": str(network), "step": step,
            "total": global_count + len(non_global),
            "global_count": global_count, "non_global": non_global}


def gen_ipgate():
    out = []
    for value in IPS:
        out.append({"in": value, "out": engine._canonical_ip(value)})
    pairs = [
        ("1.1.1.1", "1.1.1.1"), ("1.1.1.1", "8.8.8.8"),
        ("1.1.1.1", None), (None, "1.1.1.1"), (None, None),
        ("10.0.0.1", "10.0.0.1"), ("10.0.0.1", "1.1.1.1"),
        ("1.1.1.1", "not-an-ip"), ("::1", "::1"),
        ("::ffff:1.1.1.1", "1.1.1.1"), ("224.0.0.1", "224.0.0.1"),
        ("1.1.1.1", "1.1.1.01"),
        # Same host, two families. The oracle renders the mapped form as itself, so
        # these are two different observations and the transition is a change; a
        # port that unmaps before comparing reports "unchanged" and hides it.
        ("::ffff:1.1.1.1", "1.1.1.1"),
        ("::ffff:1.1.1.1", "::ffff:1.1.1.1"),
        # Mapped private: judged by the embedded address, so it is not a valid
        # answer at all and the pair degrades to unknown.
        ("::ffff:10.0.0.1", "::ffff:10.0.0.1"),
        ("::ffff:10.0.0.1", "1.1.1.1"),
        # 192.0.0.9/.10 sit inside 192.0.0.0/24 and are still public.
        ("192.0.0.9", "192.0.0.10"),
        ("192.0.0.8", "192.0.0.9"),
    ]
    return {
        "ips": out,
        "changes": [{"previous": a, "current": b,
                     "out": engine.classify_egress_change(a, b)}
                    for a, b in pairs],
        # The tables themselves. The Go gate compiles them in; if the oracle's
        # tables ever move, this is what fails, not a random address in the list.
        "tables": {"ipv4": _tables(ipaddress.IPv4Address),
                   "ipv6": _tables(ipaddress.IPv6Address)},
        # Complete structural coverage: every IPv4 /16 and every IPv6 /16, the whole
        # of 192.0.0.0/24 (where the two IPv4 exceptions live), every /32 inside
        # 2001::/16 (where the IPv6 exceptions live) and all of 3fff::/20.
        "grids": [
            _scan(ipaddress.ip_network("0.0.0.0/0"), 16),
            _scan(ipaddress.ip_network("192.0.0.0/24"), 32),
            _scan(ipaddress.ip_network("::/0"), 16),
            _scan(ipaddress.ip_network("2001::/16"), 32),
            _scan(ipaddress.ip_network("3fff::/16"), 32),
        ],
    }


# ---------------------------------------------------------------------------
# slot builders and the normalize gates
# ---------------------------------------------------------------------------

def slot_json(slot):
    return {"status": slot["status"], "latency_ms": slot["latency_ms"],
            "error_code": slot["error_code"], "ip": slot.get("ip")}


def gen_slots():
    codes = sorted(engine.ERROR_CODES) + ["bogus", "", None, 7]
    probes = [{"code": code, "out": slot_json(engine._probe_slot(code))}
              for code in codes]
    egress = [{"code": code, "out": slot_json(engine._egress_slot(code))}
              for code in codes]
    latencies = [0, 1, 0.4, 0.5, 1.5, 2.5, -1, -0.5, 999.5, 1000.49, 1000.5,
                 123456.789]
    ok = [{"ms": ms, "out": slot_json(engine._ok_slot(ms))} for ms in latencies]
    normalize = []
    for status in ("ok", "failed", "weird", None):
        for code in ("NONE", "timeout", "unavailable", "bogus", None):
            for latency in (0, 5, -3, None, True, 1.5, "x"):
                raw = {"status": status, "latency_ms": latency,
                       "error_code": code}
                normalize.append({
                    "in": slot_json(raw),
                    "probe": slot_json(engine._normalize_probe(raw)),
                    "egress": slot_json(engine._normalize_egress(
                        dict(raw, ip="1.1.1.1"))),
                    "egress_private": slot_json(engine._normalize_egress(
                        dict(raw, ip="10.0.0.1"))),
                    "egress_none": slot_json(engine._normalize_egress(raw)),
                })
    return {"probe_slot": probes, "egress_slot": egress, "ok_slot": ok,
            "normalize": normalize,
            "dark": {slot: slot_json(value)
                     for slot, value in engine._dark_slots().items()}}


# ---------------------------------------------------------------------------
# egress answer parsing
# ---------------------------------------------------------------------------

BODIES = [b"1.1.1.1", b"1.1.1.1\n", b" 1.1.1.1 ", b"1.1.1.1\r\n",
          b"10.0.0.1", b"::1", b"", b"\xff\xfe", b"1.1.1.1\n8.8.8.8",
          b"not an ip", b"1.1.1.1\x00", b"2606:4700::1111"]


def gen_egress_answer():
    out = []
    for body in BODIES:
        ip, code = engine._parse_egress_answer(body)
        out.append({"body": body.decode("latin-1"), "ip": ip, "code": code})
    return out


# ---------------------------------------------------------------------------
# UDP query encoding and reply classification
# ---------------------------------------------------------------------------

QUERY_NAMES = ["example.com", "a.b", "x", "one.one.one.one",
               "a" * 63 + ".com", "a" * 64 + ".com", "", "exa mple.com",
               "ünicode.com", ("a." * 127) + "a", "trailing.dot."]


def gen_udp():
    queries = []
    for name in QUERY_NAMES:
        try:
            packet = engine._udp_encode_query(name, 0x1234)
            queries.append({"name": name, "ok": True,
                            "hex": packet.hex(),
                            "question_hex": packet[12:].hex()})
        except engine.SpecError:
            queries.append({"name": name, "ok": False})

    question = engine._udp_encode_query("example.com", 0x1234)[12:]
    replies = []

    def case(label, data, query_id=0x1234, max_bytes=2048):
        replies.append({"label": label,
                        "code": engine._udp_classify_reply(
                            data, query_id, max_bytes, question)})

    good = (bytes.fromhex("123481800001000100000000") + question
            + bytes.fromhex("c00c000100010000003c000401010101"))
    case("good", good)
    case("short", b"\x12\x34")
    case("wrong-id", bytes([0x99, 0x99]) + good[2:])
    case("no-qr", good[:2] + bytes([0x01, 0x80]) + good[4:])
    case("qd-zero", good[:4] + b"\x00\x00" + good[6:])
    case("truncated-flag", good[:2] + bytes([0x83, 0x80]) + good[4:])
    case("rcode-nxdomain", good[:3] + bytes([0x83]) + good[4:])
    case("rcode-servfail", good[:3] + bytes([0x82]) + good[4:])
    case("question-mismatch", good[:12] + b"\x07other\x03com\x00" + good[12 + len(question):])
    case("too-large", good, max_bytes=8)
    case("exact-question-only", bytes.fromhex("123481800001000000000000") + question)
    case("extra-bytes-ok", good + b"\x00\x00")
    case("header-only", bytes.fromhex("123481800001000000000000"))
    return {"queries": queries, "replies": replies}


# ---------------------------------------------------------------------------
# spec construction (which inputs are refused)
# ---------------------------------------------------------------------------

def attempt(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
        return "ok"
    except engine.SpecError:
        return "spec_error"
    except TypeError:
        return "type_error"


def gen_specs():
    dns = [{"hostname": value,
            "out": attempt(engine.DnsProbeSpec, hostname=value)}
           for value in ["example.com", "", "a" * 253, "a" * 254, None, 7]]
    https = []
    for host, port, path in [("1.1.1.1", 443, "/"), ("", 443, "/"),
                             ("h", 0, "/"), ("h", 65536, "/"),
                             ("h", 443, ""), ("h", 443, "/" + "a" * 2048)]:
        https.append({"host": host, "port": port, "path": path,
                      "out": attempt(engine.HttpsProbeSpec, host=host,
                                     port=port, path=path)})
    udp = []
    for resolver, query, port in [("1.1.1.1", "example.com", 53),
                                  ("not-an-ip", "example.com", 53),
                                  ("::1", "example.com", 53),
                                  ("1.1.1.1", "", 53),
                                  ("1.1.1.1", "example.com", 0),
                                  ("1.1.1.1", "example.com", 65536)]:
        udp.append({"resolver": resolver, "query": query, "port": port,
                    "out": attempt(engine.UdpProbeSpec, resolver_host=resolver,
                                   query_hostname=query, resolver_port=port)})
    statuses = []
    for value in [{200}, set(), {99}, {600}, {200, 301}]:
        statuses.append({"statuses": sorted(value),
                         "out": attempt(engine.HttpsProbeSpec, host="h",
                                        port=443, path="/",
                                        allowed_statuses=frozenset(value))})
    return {"dns": dns, "https": https, "udp": udp, "statuses": statuses}


# ---------------------------------------------------------------------------
# the dark cycle and the cycle-id / epoch gates
# ---------------------------------------------------------------------------

CYCLE_IDS = ["0123456789abcdef0123456789abcdef", "0123456789ABCDEF0123456789abcdef",
             "short", "", "0123456789abcdef0123456789abcde", None, 7,
             "0123456789abcdef0123456789abcdef "]


def gen_cycle():
    dark = engine.run_probe_cycle()
    dark_result = {key: dark[key] for key in ("v", "dns", "https", "udp", "egress")}
    dark_egress = slot_json(dark["egress"])
    ids = []
    for value in CYCLE_IDS:
        out = engine.run_probe_cycle(cycle_id=value)
        ids.append({"in": value, "kept": out["cycle_id"] == value,
                    "shape": bool(engine._CYCLE_ID_RE.match(out["cycle_id"]))})
    return {"dark": dark_result, "dark_egress": dark_egress, "cycle_ids": ids}


# ---------------------------------------------------------------------------
# opt-in target resolution
# ---------------------------------------------------------------------------

TARGET_DOCS = [
    ("absent", None),
    ("not-json", "{"),
    ("empty-object", "{}"),
    ("wrong-version", '{"v":2}'),
    ("version-only", '{"v":1}'),
    ("production", '{"v":1,"source":"production"}'),
    ("production-extra", '{"v":1,"source":"production","dns":{}}'),
    ("production-wrong", '{"v":1,"source":"other"}'),
    ("dns-only", '{"v":1,"dns":{"hostname":"example.com"}}'),
    ("https-only", '{"v":1,"https":{"host":"1.1.1.1","port":443,"path":"/"}}'),
    ("udp-only", '{"v":1,"udp":{"resolver_host":"1.1.1.1",'
                 '"query_hostname":"example.com","resolver_port":53}}'),
    ("egress-only", '{"v":1,"egress":{"host":"api.ipify.org","port":443,"path":"/"}}'),
    ("extra-key", '{"v":1,"dns":{"hostname":"example.com"},"nope":1}'),
    ("bad-dns", '{"v":1,"dns":{"hostname":""}}'),
    ("bad-udp", '{"v":1,"udp":{"resolver_host":"example.com",'
                '"query_hostname":"example.com"}}'),
    ("empty-slots", '{"v":1,"dns":null}'),
    ("array-doc", '[]'),
    ("nested-array", '{"v":1,"dns":[]}'),
]


def gen_targets():
    """Resolve each document through the oracle's OWN opt-in path.

    The oracle reads its document from the environment, so the corpus drives it the
    same way production does rather than calling an internal helper that only a
    test would use.
    """
    out = []
    saved = os.environ.pop(scheduler.TARGETS_ENV_VAR, None)
    try:
        for name, body in TARGET_DOCS:
            if body is None:
                os.environ.pop(scheduler.TARGETS_ENV_VAR, None)
                targets, source, startup = scheduler._startup_targets()
                out.append({"name": name, "source": source, "startup": startup,
                            "enabled": targets is not None,
                            "production": False})
                continue
            fd, path = tempfile.mkstemp(prefix="probecase-", suffix=".json")
            os.close(fd)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(body)
            os.environ[scheduler.TARGETS_ENV_VAR] = path
            try:
                targets, source, startup = scheduler._startup_targets()
                out.append({"name": name, "source": source, "startup": startup,
                            "enabled": targets is not None,
                            "production": targets is not None
                            and targets == scheduler.production_targets()})
            finally:
                os.unlink(path)
    finally:
        os.environ.pop(scheduler.TARGETS_ENV_VAR, None)
        if saved is not None:
            os.environ[scheduler.TARGETS_ENV_VAR] = saved
    # A path that does not exist at all is the ordinary dark state.
    os.environ[scheduler.TARGETS_ENV_VAR] = os.path.join(
        tempfile.gettempdir(), "probecase-does-not-exist.json")
    try:
        targets, source, startup = scheduler._startup_targets()
        out.append({"name": "missing-path", "source": source, "startup": startup,
                    "enabled": targets is not None, "production": False})
    finally:
        os.environ.pop(scheduler.TARGETS_ENV_VAR, None)
    return out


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
    hashes = {rel: source_digest(os.path.join(REPO, "monitor-v2", rel))
              for rel in SOURCES}
    corpus = {
        "provenance": {"python": "%d.%d" % sys.version_info[:2], "sources": hashes},
        "ipgate": gen_ipgate(),
        "slots": gen_slots(),
        "egress_answer": gen_egress_answer(),
        "udp": gen_udp(),
        "specs": gen_specs(),
        "cycle": gen_cycle(),
        "targets": gen_targets(),
    }
    emit(json.dumps(corpus, indent=1, sort_keys=True, ensure_ascii=True))


if __name__ == "__main__":
    main()
