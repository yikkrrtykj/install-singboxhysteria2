"""Generate the journal differential corpus by running the REAL oracle.

This is not a table of expected values typed by hand. It imports the shipped
`journal_reader` package, feeds it the same inputs the Go tests feed the port,
and records what it answered. A hand-written expectation table can only encode
what the author believed the oracle did; this encodes what it does.

The golden file records the sha256 of every oracle source it imported. The Go
side refuses to run against a golden whose recorded hash does not match the
checkout, so the corpus cannot silently rot when the oracle changes: it has to be
regenerated, which makes the change visible in review.

    python gen_journalcases.py > journalcases.json
"""

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "monitor-v2"))

from journal_reader import cursor as cursor_mod          # noqa: E402
from journal_reader import fingerprint, normalize, state  # noqa: E402
from journal_reader import classifier, eligibility        # noqa: E402
from journal_reader import schema, ingest_contract        # noqa: E402
from journal_reader import reader as reader_mod           # noqa: E402

# The fingerprint key is fixed so the corpus is reproducible. It is a test key
# and is never written anywhere near a real state directory.
KEY = bytes(range(32))
RUN = "0123456789abcdef0123456789abcdef"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


# ---------------------------------------------------------------------------
# cursor
# ---------------------------------------------------------------------------

CURSORS = [
    "s=abc123;i=1f2e;b=deadbeef;m=0001;t=5f;x=1",
    "s=abc;i=1",
    "a",
    "",
    " leading",
    "trailing ",
    "has\ttab",
    "has\nnewline",
    "has\x7fdel",
    "has\x85nel",
    "x" * 4096,
    "x" * 4097,
    "ünïcode-ok",
    "-- cursor: nested",
]

SHOW_CURSOR_INPUTS = [
    "-- cursor: s=abc;i=1\n",
    "cursor: s=abc;i=1\n",
    "-- cursor: s=abc;i=1\ntrailing text\n",
    "-- cursor: two tokens here\n",
    "-- cursor:\n",
    "prefix\n-- cursor: s=abc;i=1\n",
    "no cursor at all",
    "-- cursor: s=abc;i=1",
    "-- cursor: s=abc;i=1\r\n",
]


def gen_cursor():
    return {
        "validate": [{"in": value, "valid": cursor_mod.validate_cursor(value)}
                     for value in CURSORS],
        "show": [{"in": value,
                  "out": cursor_mod.parse_show_cursor(value)}
                 for value in SHOW_CURSOR_INPUTS],
    }


# ---------------------------------------------------------------------------
# normalize + classify + eligibility
# ---------------------------------------------------------------------------

MESSAGES = [
    "ERROR failed to dial tcp 1.2.3.4:443: i/o timeout",
    "2026-09-22T10:11:12Z ERROR failed to dial tcp 1.2.3.4:443: i/o timeout",
    "2026-09-22 10:11:12 WARN dial tcp example.com:443: connect: connection refused",
    "[  123] INFO starting",
    "t=2026-09-22T10:11:12z error quic handshake failed",
    "2026/09/22 10:11:12 error tls: bad certificate",
    "error: vless-in: no such host",
    "warn hy2-in: connection reset by peer",
    "info hy2-in: connection reset by peer",
    "debug noise",
    "no level token, network is unreachable",
    "no level token, quic invalid packet",
    "no level token, quic version negotiation",
    "plain message with nothing interesting",
    "ERROR",
    "ERROR:",
    "ERROR_code not a level",
    "error processing request id=42",
    "  ERROR   spaced out  ",
    "ERROR 2026-09-22T10:11:12Z nested timestamp",
    "ERROR 2026-09-22 10:11:12 nested plain timestamp",
    "ERROR x509: certificate signed by unknown authority",
    "ERROR unexpected EOF",
    "ERROR context canceled",
    "ERROR use of closed network connection",
    "ERROR broken pipe",
    "ERROR cannot assign requested address",
    "ERROR no route to host",
    "ERROR deadline exceeded",
    "ERROR timeout waiting for handshake",
    "ERROR dial tcp 10.0.0.1:853: i/o timeout",
    "ERROR dial udp 8.8.8.8:53: read: connection refused",
    "ERROR dial tcp [::1]:25: connect: connection refused",
    "ERROR dial tcp host.example:587",
    "ERROR dial tcp 1.2.3.4:99999",
    "ERROR dial tcp 1.2.3.4:0",
    "ERROR reality handshake failed",
    "ERROR hysteria2 stream reset",
    "ERROR something happened to https://example.com/path",
    "ERROR user@example.com rejected",
    "ERROR token=abcdefghijklmnopqrstuvwxyz012345",
    'ERROR "quoted span" after',
    "ERROR face dead add bed",
    "ERROR abc def",
    "ERROR lookups failed",
    "ERROR dns query failed",
    "ERROR İstanbul uppercase dotted I",
    "\x00\x01 binary garbage",
    "",
]

PRIORITIES = [None, "3", "0", "4", "5", "7", "8", "10", "", "  ", "03",
              3, 4, 5, 0, True, False, 3.0, "x"]


def gen_text():
    return {
        "normalize": [{"in": value, "out": list(normalize.normalize_message(value))}
                      for value in MESSAGES],
        "assess": [
            {"message": message, "priority": priority,
             "out": eligibility.assess(message, priority)}
            for message in MESSAGES for priority in PRIORITIES
        ],
        "template": [
            {"in": value,
             "template": fingerprint.build_template(normalize.normalize_message(value)[0]),
             "residual": fingerprint.residual_unsafe(
                 fingerprint.build_template(normalize.normalize_message(value)[0])),
             "fp": fingerprint.fingerprint(
                 KEY,
                 fingerprint.build_template(normalize.normalize_message(value)[0]))}
            for value in MESSAGES
        ],
    }


# ---------------------------------------------------------------------------
# exchange schema
# ---------------------------------------------------------------------------

def header(**over):
    base = {"t": "h", "v": 1, "cv": 1, "seq": 1, "run": RUN, "epoch": 1,
            "boundary": "NONE", "lines": 0, "eligible": 0, "info_dropped": 0,
            "nomatch_dropped": 0, "priority_unusable": 0, "pfail": 0,
            "limited": 0}
    base.update(over)
    return base


def event(**over):
    base = {"t": "e", "ts": 1757000000.5, "cls": "dns", "proto": "Reality",
            "port": 443, "dcls": "https443", "fp": None, "n": 1}
    base.update(over)
    return base


HEADERS = [
    header(),
    header(seq=0),
    header(seq="1"),
    header(seq=1.0),
    header(epoch=0),
    header(v=2),
    header(cv=2),
    header(run="short"),
    header(run=RUN.upper()),
    header(boundary="COLD_START"),
    header(boundary="SOURCE_GAP"),
    header(boundary="none"),
    header(lines=-1),
    header(limited=True),
    header(extra=1),
    {k: v for k, v in header().items() if k != "pfail"},
    {k: v for k, v in header().items() if k != "t"},
    dict(header(), t="e"),
]

EVENTS = [
    event(),
    event(port=None, dcls=None),
    event(port=None, dcls="quic"),
    event(cls="other", fp="0123456789abcdef"),
    event(cls="other", fp="0123456789ABCDEF"),
    event(cls="other", fp="0123456789abcde"),
    event(cls="dns", fp="0123456789abcdef"),
    event(cls="nope"),
    event(proto="OTHER"),
    event(proto="reality"),
    event(ts=0),
    event(ts=-1),
    event(ts=1e11),
    event(ts=1e11 + 1),
    event(ts="1757000000.5"),
    event(ts=True),
    event(port=0),
    event(port=65536),
    event(port=65535),
    event(n=0),
    event(n=1.5),
    event(extra=1),
    {k: v for k, v in event().items() if k != "fp"},
    dict(event(), dcls="other", port=None),
]

EXCHANGE_BODIES = [
    canonical(header()) + "\n",
    canonical(header()) + "\n" + canonical(event()) + "\n",
    canonical(header()) + "\n" + canonical(event()) + "\n" + canonical(event()) + "\n",
    canonical(header()) + "\n",
    canonical(header()) + "\n\n",
    "",
    "\n",
    canonical(event()) + "\n",
    canonical(header()) + "\n" + canonical(header()) + "\n",
    canonical(header(seq=2)) + "\n",
    "not json\n",
    "[1,2,3]\n",
    canonical(header()) + "\n" + canonical(event(cls="nope")) + "\n",
    canonical(header()) + "\n" + "{\"t\":\"e\"}\n",
    canonical(header()) + "\r\n",
    canonical(header()),
]


def gen_schema():
    return {
        "header": [{"obj": obj, "valid": schema.validate_header(obj)}
                   for obj in HEADERS],
        "event": [{"obj": obj, "valid": schema.validate_event(obj)}
                  for obj in EVENTS],
        "exchange": [{"body": body, "seq": 1,
                      "code": schema.parse_exchange_text(body, 1)}
                     for body in EXCHANGE_BODIES]
                    + [{"body": canonical(header(seq=3)) + "\n", "seq": 1,
                        "code": schema.parse_exchange_text(
                            canonical(header(seq=3)) + "\n", 1)}],
    }


# ---------------------------------------------------------------------------
# state grammar + recovery table
# ---------------------------------------------------------------------------

COMMITTEDS = [
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "COLD_START",
     "source": {"mode": "cursor", "value": "s=abc;i=1"}},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "COLD_START",
     "source": {"mode": "since", "value": "2026-12-05 21:00:00"}},
    {"v": 1, "seq": -1, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "cursor", "value": "c"}},
    {"v": 1, "seq": 0, "epoch": 0, "boundary": "NONE",
     "source": {"mode": "cursor", "value": "c"}},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "nope",
     "source": {"mode": "cursor", "value": "c"}},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "since", "value": "2026-02-30 00:00:00"}},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "since", "value": "2026-12-05T21:00:00"}},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "cursor", "value": ""}},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "other", "value": "c"}},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "NONE"},
    {"v": 2, "seq": 0, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "cursor", "value": "c"}},
    {"v": 1, "seq": True, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "cursor", "value": "c"}},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "cursor", "value": "c"}, "extra": 1},
    {"v": 1, "seq": 0, "epoch": 1, "boundary": "NONE",
     "source": {"mode": "cursor", "value": "c", "x": 1}},
]

PENDINGS = [
    {"v": 1, "run": RUN, "seq": 1, "epoch": 1, "boundary": "COLD_START",
     "source_end": {"mode": "cursor", "value": "s=abc;i=1"}},
    {"v": 1, "run": RUN, "seq": 0, "epoch": 1, "boundary": "NONE",
     "source_end": {"mode": "cursor", "value": "c"}},
    {"v": 1, "run": RUN, "seq": 1, "epoch": 1, "boundary": "NONE",
     "source_end": {"mode": "since", "value": "2026-12-05 21:00:00"}},
    {"v": 1, "run": "nope", "seq": 1, "epoch": 1, "boundary": "NONE",
     "source_end": {"mode": "cursor", "value": "c"}},
    {"v": 1, "run": RUN, "seq": 1, "epoch": 0, "boundary": "NONE",
     "source_end": {"mode": "cursor", "value": "c"}},
]


def recovery_case(committed, pending, durable, header_ok):
    """Run the oracle's recovery table with a synthetic directory.

    `header_ok` says whether the durable file's header agrees with pending; the
    temp directory is built to match so `header_matches` is exercised for real
    rather than stubbed.
    """
    other_run = "ffffffffffffffffffffffffffffffff"
    tmp = tempfile.mkdtemp(prefix="jrcase-")
    try:
        for seq in durable:
            body = canonical(header(seq=seq,
                                    run=(pending["run"] if header_ok and pending
                                         and seq == pending["seq"] else other_run)))
            with open(os.path.join(tmp, state.ev_filename(seq)), "w") as fh:
                fh.write(body + "\n")
        row, action = state.evaluate_recovery(committed, pending, set(durable), tmp)
        return row, action
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def gen_state():
    cases = []
    for obj in COMMITTEDS:
        cases.append({"kind": "committed", "obj": obj,
                      "valid": state.validate_committed(obj)})
    for obj in PENDINGS:
        cases.append({"kind": "pending", "obj": obj,
                      "valid": state.validate_pending(obj)})

    c0 = {"v": 1, "seq": 0, "epoch": 1, "boundary": "COLD_START",
          "source": {"mode": "cursor", "value": "c0"}}
    c3 = {"v": 1, "seq": 3, "epoch": 2, "boundary": "NONE",
          "source": {"mode": "cursor", "value": "c3"}}
    p4 = {"v": 1, "run": RUN, "seq": 4, "epoch": 2, "boundary": "NONE",
          "source_end": {"mode": "cursor", "value": "c4"}}
    p2 = dict(p4, seq=2)
    p6 = dict(p4, seq=6)

    recovery = [
        ("first-activation", None, None, [], True),
        ("no-committed-with-pending", None, p4, [], True),
        ("no-committed-with-durable", None, None, [1], True),
        ("settled", c0, None, [], True),
        ("durable-next-without-pending", c0, None, [1], True),
        ("durable-above-without-pending", c3, None, [5], True),
        ("stale-pending", c3, p2, [], True),
        ("pending-leaps", c3, p6, [], True),
        ("pending-above-with-durable-above", c3, p4, [6], True),
        ("pending-no-file", c3, p4, [], True),
        ("pending-file-agrees", c3, p4, [4], True),
        ("pending-file-disagrees", c3, p4, [4], False),
        ("pending-file-agrees-with-later", c3, p4, [4, 7], True),
    ]
    out = []
    for name, committed, pending, durable, header_ok in recovery:
        row, action = recovery_case(committed, pending, durable, header_ok)
        out.append({"name": name, "committed": committed, "pending": pending,
                    "durable": durable, "header_ok": header_ok,
                    "row": row, "action": action})
    return {"grammar": cases, "recovery": out}


# ---------------------------------------------------------------------------
# batch aggregation + exchange body
# ---------------------------------------------------------------------------


class _KeyStub:
    """Stands in for the reader: the only method _Batch.absorb calls."""

    def _fingerprint_key(self):
        return KEY


BATCH_STEPS = [
    ("error", "ERROR failed to dial tcp 1.2.3.4:443: i/o timeout", None),
    ("error", "ERROR failed to dial tcp 1.2.3.4:443: i/o timeout", None),
    ("error", "ERROR vless-in: no such host", None),
    ("warn", "WARN hy2-in: connection reset by peer", None),
    ("info", "INFO ignored", None),
    ("debug", "DEBUG ignored", None),
    ("tokenless", "something unmatched here", "3"),
    ("tokenless", "something unmatched here", "5"),
    ("tokenless", "something unmatched here", None),
    ("error", "ERROR mystery failure one", None),
    ("error", "ERROR mystery failure two", None),
    ("error", "ERROR mystery failure three", None),
    ("error", "ERROR mystery failure four", None),
    ("error", "ERROR mystery failure five", None),
    ("error", "ERROR mystery failure six", None),
    ("error", "ERROR mystery failure seven", None),
    ("error", "ERROR mystery failure eight", None),
    ("error", "ERROR mystery failure nine", None),
    ("error", "ERROR mystery failure ten", None),
    ("error", "ERROR mystery failure eleven", None),
    ("error", "ERROR mystery failure twelve", None),
    ("error", "ERROR mystery failure thirteen", None),
    ("error", "ERROR mystery failure fourteen", None),
    ("error", "ERROR mystery failure fifteen", None),
    ("error", "ERROR mystery failure sixteen", None),
    ("error", "ERROR mystery failure seventeen", None),
    ("error", "ERROR mystery failure eighteen", None),
]


def batch_case(name, steps, base_ts=1757000000.0):
    batch = reader_mod._Batch()
    stub = _KeyStub()
    ts = base_ts
    for kind, message, priority in steps:
        ts += 0.25
        # The reader counts every non-blank line and every usable cursor before
        # handing the message to the aggregator; mirror that so the header
        # counters describe a window the reader could actually have produced.
        batch.lines += 1
        batch.processed += 1
        batch.absorb(eligibility.assess(message, priority), ts, stub)
    pending = {"epoch": 2, "boundary": "NONE"}
    body = batch.exchange_body(4, RUN, pending)
    lines = body.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return {"name": name, "steps": [[k, m, p] for k, m, p in steps],
            "base_ts": base_ts, "seq": 4, "run": RUN,
            "epoch": 2, "boundary": "NONE",
            "lines": lines, "body": body,
            "counters": {"lines": batch.lines, "processed": batch.processed,
                         "pfail": batch.pfail, "eligible": batch.eligible,
                         "info_dropped": batch.info_dropped,
                         "nomatch_dropped": batch.nomatch_dropped,
                         "priority_unusable": batch.priority_unusable,
                         "limited": batch.limited}}


def gen_batch():
    # One big window that overflows MAX_RECORDS_PER_FILE, so the deterministic
    # fold is exercised rather than assumed.
    # Distinct templates, hence distinct fingerprints, hence distinct groups.
    # The words are built from g..z only: the a-f range would be eaten by the
    # oracle's IPv6-ish drop rule and collapse every template onto one hash.
    def word(index):
        letters = []
        value = index
        for _ in range(4):
            letters.append(chr(ord("g") + value % 20))
            value //= 20
        return "".join(letters)

    # One big window of distinct OTHER-class buckets: the fold must group them
    # by class, and there are more buckets than MAX_RECORDS_PER_FILE.
    distinct = [("error", "ERROR zebra " + word(index), None)
                for index in range(240)]
    # A second window where several buckets share a class but differ by port,
    # so the fold's per-class buckets each accumulate more than one group.
    ports = [("error", "ERROR dial tcp 10.1.1.%d:%d: i/o timeout" % (index, 1000 + index),
              None) for index in range(240)]
    return [
        batch_case("small", BATCH_STEPS),
        batch_case("overflow-distinct", distinct),
        batch_case("overflow-ports", ports),
        batch_case("empty", []),
    ]


# ---------------------------------------------------------------------------
# ingest settlement
# ---------------------------------------------------------------------------


def settle_case(name, files, terminal, fail_at=None):
    """Run the oracle's settle() over a real directory of real exchange files."""
    tmp = tempfile.mkdtemp(prefix="jrcase-")
    try:
        for seq, body in files:
            with open(os.path.join(tmp, "ev-%d.jsonl" % seq), "w") as fh:
                fh.write(body)
        applied = []

        def apply_fn(header_obj, records, seq):
            if fail_at is not None and seq == fail_at:
                raise RuntimeError("apply refused")
            applied.append({"seq": seq, "records": len(records),
                            "run": header_obj.get("run")})

        result = ingest_contract.settle(tmp, terminal, apply_fn)
        result["rejected_codes"] = {str(k): v
                                    for k, v in result["rejected_codes"].items()}
        return {"name": name, "terminal": terminal, "fail_at": fail_at,
                "files": [{"seq": s, "body": b} for s, b in files],
                "result": result, "applied": applied}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def gen_settle():
    good = lambda seq: canonical(header(seq=seq)) + "\n" + canonical(event()) + "\n"
    empty_ok = lambda seq: canonical(header(seq=seq)) + "\n"
    bad = "not json\n"
    cases = [
        settle_case("nothing", [], 0),
        settle_case("single", [(1, good(1))], 0),
        settle_case("contiguous", [(1, good(1)), (2, good(2))], 0),
        settle_case("already-terminal", [(1, good(1))], 1),
        settle_case("gap-then-file", [(3, good(3))], 0),
        settle_case("file-then-gap", [(1, good(1)), (4, good(4))], 0),
        settle_case("rejected-in-middle", [(1, good(1)), (2, bad), (3, good(3))], 0),
        settle_case("rejected-first", [(1, bad), (2, good(2))], 0),
        settle_case("seq-mismatch", [(1, canonical(header(seq=9)) + "\n")], 0),
        settle_case("apply-fails", [(1, good(1)), (2, good(2)), (3, good(3))], 0,
                    fail_at=2),
        settle_case("apply-fails-first", [(1, good(1)), (2, good(2))], 0,
                    fail_at=1),
        settle_case("header-only", [(1, empty_ok(1)), (2, empty_ok(2))], 0),
        settle_case("late-arrival-below-terminal", [(1, good(1)), (2, good(2))], 2),
        settle_case("big-gap", [(9, good(9))], 0),
    ]
    # An UNREADABLE directory is not an empty one. The oracle raises; record the
    # exception class name so the Go side can be held to the same distinction.
    missing = os.path.join(tempfile.gettempdir(), "jrcase-does-not-exist-xyz")
    try:
        ingest_contract.settle(missing, 0, lambda *a: None)
        unreadable = "no-error"
    except ingest_contract.ExchangeDirUnreadable:
        unreadable = "ExchangeDirUnreadable"
    except OSError as exc:  # pragma: no cover - would be a contract change
        unreadable = type(exc).__name__
    return {"cases": cases, "unreadable_dir": unreadable}


# ---------------------------------------------------------------------------
# provenance
# ---------------------------------------------------------------------------

SOURCES = [
    "journal_reader/codes.py", "journal_reader/cursor.py",
    "journal_reader/classifier.py", "journal_reader/normalize.py",
    "journal_reader/eligibility.py", "journal_reader/fingerprint.py",
    "journal_reader/schema.py", "journal_reader/state.py",
    "journal_reader/reader.py", "journal_reader/ingest_contract.py",
    "journal_reader/journal_time.py",
]


def hashes():
    return {rel: source_digest(os.path.join(REPO, "monitor-v2", rel))
            for rel in SOURCES}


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
    corpus = {
        "provenance": {"python": "%d.%d" % sys.version_info[:2], "sources": hashes()},
        "cursor": gen_cursor(),
        "text": gen_text(),
        "schema": gen_schema(),
        "state": gen_state(),
        "batch": gen_batch(),
        "settle": gen_settle(),
    }
    emit(json.dumps(corpus, indent=1, sort_keys=True, ensure_ascii=True))


if __name__ == "__main__":
    main()
