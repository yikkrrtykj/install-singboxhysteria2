"""Generate the incident-classifier differential corpus from the REAL oracle.

Every expectation is the shipped `web.incident_classifier` answer, not a
transcription of what this port's author believed. The golden records the sha256 of
the oracle source so the Go side can refuse a stale corpus instead of comparing
against a stale answer.

    python gen_incidentcases.py > incidentcases.json
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "monitor-v2"))

from web import incident_classifier as oracle          # noqa: E402

SOURCES = ["web/incident_classifier.py"]

START = 1756999980.0            # 1757000000 is NOT 60-aligned; this is
BUCKET = 60.0                   # ... the same minute, aligned.
SAMPLES_PER_BUCKET = 6          # the 5 s beat, cut to the minimum that
                                # still counts as a full bucket


def window(buckets, start=START):
    return {"start_epoch": start, "end_epoch": start + buckets * BUCKET}


def sample(epoch, total=10, reality=6, hy2=4, other=0, api="CONNECTED",
           collector_stale=0):
    return {"epoch": epoch, "collector_stale": collector_stale,
            "api_status": api,
            "total_active_connections": total,
            "reality_active_connections": reality,
            "hysteria2_active_connections": hy2,
            "other_active_connections": other}


def device(epoch, name="vmix-01", inbound="vless-in", active=0, reason="change"):
    return {"epoch": epoch, "device": name, "inbound": inbound,
            "active_connections": active, "reason": reason}


def probe(epoch, dns=("ok", "NONE"), https=("ok", "NONE"), udp=("ok", "NONE"),
          egress=("ok", "NONE"), change="unchanged"):
    row = {"epoch": epoch, "egress_change": change}
    for slot, pair in (("dns", dns), ("https", https), ("udp", udp),
                       ("egress", egress)):
        row[slot + "_status"] = pair[0]
        row[slot + "_error_code"] = pair[1]
    return row


def journal(ts, cls="reset", proto="Reality", dcls="NONE", port=0, n=1):
    return {"ts": ts, "cls": cls, "proto": proto, "dcls": dcls, "port": port,
            "n": n}


def audit(epoch, kind="gap", code="sequence_gap"):
    return {"epoch": epoch, "kind": kind, "code": code}


def bundle(buckets=10, samples=None, device_states=None, probe_rows=None,
           journal_events=None, audit_rows=None, health=None, reader=None,
           start=START):
    return {
        "window": window(buckets, start),
        "health": health if health is not None else
        {"enabled": True, "degraded": False, "last_error_code": None},
        "reader": reader if reader is not None else {"status": "fresh"},
        "samples": samples if samples is not None else [],
        "device_states": device_states if device_states is not None else [],
        "probe_rows": probe_rows if probe_rows is not None else [],
        "journal_events": journal_events if journal_events is not None else [],
        "audit": audit_rows if audit_rows is not None else [],
    }


def samples_every_bucket(buckets, shape, start=START, per=SAMPLES_PER_BUCKET):
    """`shape(index)` returns the (total, reality, hy2, other) tuple for a bucket."""
    out = []
    for index in range(buckets):
        total, reality, hy2, other = shape(index)
        for tick in range(per):
            out.append(sample(start + index * BUCKET + tick * 5.0, total,
                              reality, hy2, other))
    return out


def probes_every_bucket(buckets, shape, start=START):
    out = []
    for index in range(buckets):
        row = shape(index)
        if row is not None:
            out.append(probe(start + index * BUCKET + 30.0, **row))
    return out


def steady(buckets, total=10, reality=6, hy2=4, other=0):
    return samples_every_bucket(buckets, lambda _i: (total, reality, hy2, other))


def healthy_probes(buckets):
    return probes_every_bucket(buckets, lambda _i: {})


# ---------------------------------------------------------------------------
# scenarios: every branch of the verdict tree, reached on purpose
# ---------------------------------------------------------------------------


def scenarios():
    out = []

    def add(name, doc):
        out.append({"name": name, "bundle": doc})

    add("quiet-with-both-planes",
        bundle(samples=steady(10), probe_rows=healthy_probes(10)))
    add("quiet-without-probes", bundle(samples=steady(10)))
    add("no-samples-at-all", bundle(probe_rows=healthy_probes(10)))
    add("empty-window", bundle())
    add("too-short-for-a-baseline",
        bundle(buckets=3, samples=steady(3), probe_rows=healthy_probes(3)))

    drop = samples_every_bucket(
        10, lambda i: (10, 6, 4, 0) if i < 3 else (2, 1, 1, 0))
    add("count-drop-only", bundle(samples=drop, probe_rows=healthy_probes(10)))

    burst = [journal(START + 5 * BUCKET + 1.0, cls="reset", proto="Reality", n=8)]
    add("reality-drop-with-journal-burst",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst))

    hy2_drop = samples_every_bucket(
        10, lambda i: (14, 8, 6, 0) if i < 3 else (8, 8, 1, 0))
    add("hy2-drop-with-journal-burst",
        bundle(samples=hy2_drop, probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + 1.0,
                                       cls="quic_error", proto="Hysteria2",
                                       n=9)]))

    add("generic-journal-burst",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + 1.0,
                                       cls="dial_timeout", proto="OTHER",
                                       dcls="https443", port=443, n=7)]))

    failing = probes_every_bucket(
        10, lambda i: {} if i < 5 else
        {"dns": ("failed", "timeout"), "https": ("failed", "connect_failed"),
         "egress": ("failed", "timeout")})
    add("probe-failure-with-journal",
        bundle(samples=drop, probe_rows=failing, journal_events=burst))
    add("probe-failure-alone",
        bundle(samples=steady(10), probe_rows=failing))

    blip = probes_every_bucket(
        10, lambda i: {"dns": ("failed", "timeout")} if i == 5 else {})
    add("single-probe-blip", bundle(samples=steady(10), probe_rows=blip))

    stale_samples = samples_every_bucket(10, lambda i: (10, 6, 4, 0))
    for row in stale_samples:
        if row["epoch"] >= START + 5 * BUCKET:
            row["api_status"] = "STALE"
    add("api-stale", bundle(samples=stale_samples, probe_rows=healthy_probes(10)))

    thin = [row for row in samples_every_bucket(10, lambda i: (10, 6, 4, 0))
            if row["epoch"] < START + 5 * BUCKET
            or row["epoch"] < START + 5 * BUCKET + 10.0]
    add("sample-coverage-gap",
        bundle(samples=thin, probe_rows=healthy_probes(10)))

    add("process-and-network-conflict",
        bundle(samples=stale_samples, probe_rows=healthy_probes(10),
               journal_events=burst))

    both_burst = [journal(START + 5 * BUCKET + 1.0, cls="reset",
                          proto="Reality", n=8),
                  journal(START + 5 * BUCKET + 2.0, cls="quic_error",
                          proto="Hysteria2", n=8)]
    # Both transports must carry a count drop of their OWN for shared_impact:
    # a HY2 baseline of 4 is below COUNT_DROP_MIN_BASELINE and never marks.
    both_drop = samples_every_bucket(
        10, lambda i: (14, 8, 6, 0) if i < 3 else (2, 1, 1, 0))
    add("both-transports-healthy-generic",
        bundle(samples=both_drop, probe_rows=healthy_probes(10),
               journal_events=both_burst))
    add("both-transports-no-generic-health",
        bundle(samples=both_drop,
               probe_rows=probes_every_bucket(
                   10, lambda i: {} if i < 5 else
                   {"dns": ("failed", "tls_failed"),
                    "udp": ("failed", "unavailable")}),
               journal_events=both_burst))

    two = samples_every_bucket(
        10, lambda i: (10, 6, 4, 0) if i < 3 or i == 6 else (2, 1, 1, 0))
    add("two-clusters",
        bundle(samples=two, probe_rows=healthy_probes(10),
               journal_events=[journal(START + 3 * BUCKET + 1.0,
                                       proto="Reality", n=8),
                               journal(START + 7 * BUCKET + 1.0,
                                       proto="Reality", n=8)]))

    add("journal-gap",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst,
               audit_rows=[audit(START + 4 * BUCKET, "gap", "sequence_gap")]))
    add("journal-rejected-batch",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst,
               audit_rows=[audit(START + 4 * BUCKET, "rejected",
                                 "exchange_bad_json")]))
    add("reader-absent",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst, reader={"status": "disabled"}))
    add("reader-stale",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst, reader={"status": "stale"}))
    add("history-degraded",
        bundle(samples=drop, probe_rows=healthy_probes(10), journal_events=burst,
               health={"enabled": True, "degraded": True,
                       "last_error_code": "history_write_failed"}))

    add("destination-burst-alone",
        bundle(samples=steady(10), probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + 1.0,
                                       cls="reset", proto="OTHER",
                                       dcls="other", port=8443, n=9)]))
    add("destination-burst-with-transport",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst + [journal(START + 5 * BUCKET + 3.0,
                                               cls="reset", proto="OTHER",
                                               dcls="other", port=8443, n=9)]))
    add("two-destinations",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst + [
                   journal(START + 5 * BUCKET + 3.0, cls="reset", proto="OTHER",
                           dcls="other", port=8443, n=9),
                   journal(START + 5 * BUCKET + 4.0, cls="reset", proto="OTHER",
                           dcls="other", port=9443, n=9)]))

    add("unattributed-journal-burst",
        bundle(samples=steady(10), probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + 1.0,
                                       cls="other", proto="OTHER", n=9)]))

    quiet_pairs = [device(START + i * BUCKET, inbound=inbound, active=0)
                   for i in range(10) for inbound in ("vless-in", "hy2-in")]
    add("device-quiet", bundle(samples=steady(10),
                               probe_rows=healthy_probes(10),
                               device_states=quiet_pairs))
    # The table is a change log, not a snapshot: a pair that did not report in a
    # bucket did not report ZERO, so the claim is refused rather than assumed.
    add("device-quiet-with-a-silent-pair",
        bundle(samples=steady(10), probe_rows=healthy_probes(10),
               device_states=[row for row in quiet_pairs
                              if row["epoch"] < START + 3 * BUCKET
                              or row["inbound"] == "vless-in"]))

    add("unusable-probe-codes",
        bundle(samples=steady(10),
               probe_rows=probes_every_bucket(
                   10, lambda i: {"dns": ("failed", "tls_failed"),
                                  "udp": ("failed", "unavailable")})))

    add("egress-ip-changed",
        bundle(samples=steady(10),
               probe_rows=probes_every_bucket(
                   10, lambda i: {"change": "changed"})))

    # -- threshold boundaries, so a constant cannot drift unpunished --------
    # COUNT_DROP_RATIO: the bucket must fall to <= 50% of the baseline. A drop to
    # exactly half marks; a drop to 60% does not. Both are pinned so a port that
    # "tidied" the comparison to a rounder number would fail here.
    at_half = samples_every_bucket(
        10, lambda i: (10, 6, 4, 0) if i < 3 else (5, 3, 2, 0))
    add("drop-to-exactly-half",
        bundle(samples=at_half, probe_rows=healthy_probes(10),
               journal_events=burst))
    above_half = samples_every_bucket(
        10, lambda i: (10, 6, 4, 0) if i < 3 else (6, 4, 2, 0))
    add("drop-just-above-half",
        bundle(samples=above_half, probe_rows=healthy_probes(10),
               journal_events=burst))

    # MIN_SAMPLES_PER_BUCKET: five samples is not a full bucket, so the count
    # comparison is not made at all and the bucket only proves the Monitor was
    # under-publishing.
    thin_baseline = samples_every_bucket(
        10, lambda i: (10, 6, 4, 0) if i < 3 else (2, 1, 1, 0), per=5)
    add("baseline-below-min-samples",
        bundle(samples=thin_baseline, probe_rows=healthy_probes(10),
               journal_events=burst))

    # COUNT_DROP_MIN_ABSOLUTE: a drop of 2.5 clients passes the ratio (2.5 <= half
    # of 5.0) but not the absolute floor, so it is not a drop at all. Only a
    # fractional mean can land in that gap, which is exactly why the floor exists.
    fractional = []
    for index in range(10):
        if index < 3:
            values = [5, 5, 5, 5, 5, 5]
        else:
            values = [2, 3, 2, 3, 2, 3]
        for tick, value in enumerate(values):
            fractional.append(sample(START + index * BUCKET + tick * 5.0,
                                     value, value, 0, 0))
    add("drop-between-ratio-and-absolute-floor",
        bundle(samples=fractional, probe_rows=healthy_probes(10),
               journal_events=burst))

    # JOURNAL_BURST_MIN_COUNT: four errors is not a burst, five is.
    add("journal-burst-at-the-count-floor",
        bundle(samples=steady(10), probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + 1.0, n=5)]))
    add("journal-burst-below-the-count-floor",
        bundle(samples=steady(10), probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + 1.0, n=4)]))

    # JOURNAL_BURST_MULTIPLIER: with a baseline of two per bucket the threshold is
    # 3 * 2 = 6, which is ABOVE the absolute floor of five -- so five is not a
    # burst even though five would be one against a quiet baseline.
    noisy = [journal(START + index * BUCKET + 1.0, n=2) for index in range(3)]
    add("journal-burst-at-the-multiplier",
        bundle(samples=steady(10), probe_rows=healthy_probes(10),
               journal_events=noisy + [journal(START + 5 * BUCKET + 1.0, n=6)]))
    add("journal-burst-below-the-multiplier",
        bundle(samples=steady(10), probe_rows=healthy_probes(10),
               journal_events=noisy + [journal(START + 5 * BUCKET + 1.0, n=5)]))

    # PROBE_HEALTH_MIN_BUCKETS: one healthy minute is not proof that the outbound
    # path was fine while the clients were dropping; two are.
    one_healthy = probes_every_bucket(
        10, lambda i: {} if i == 3 else
        {"dns": ("failed", "tls_failed"), "https": ("failed", "unavailable"),
         "egress": ("failed", "parse_failed")})
    add("one-healthy-probe-bucket",
        bundle(samples=both_drop, probe_rows=one_healthy,
               journal_events=both_burst))

    # API_STALE_BUCKET_FRACTION: half a bucket's samples naming the API stale is a
    # signal, two of six is not. The rows below are mixed on purpose -- a bucket
    # that is entirely stale cannot distinguish the fraction from any other floor.
    mixed = samples_every_bucket(10, lambda i: (10, 6, 4, 0))
    for row in mixed:
        if START + 5 * BUCKET <= row["epoch"] < START + 5 * BUCKET + 10.0:
            row["api_status"] = "STALE"
    add("api-stale-below-the-fraction",
        bundle(samples=mixed, probe_rows=healthy_probes(10),
               journal_events=burst))

    # -- the remaining closed tokens, one scenario each ---------------------
    other_drop = samples_every_bucket(
        10, lambda i: (14, 8, 0, 6) if i < 3 else (8, 8, 0, 0))
    add("other-class-count-drop",
        bundle(samples=other_drop, probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + 1.0,
                                       cls="net_unreachable", proto="Reality",
                                       n=8)]))

    add("every-journal-class-in-a-burst",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + offset,
                                       cls=name, proto="Reality", n=6)
                               for offset, name in enumerate(
                                   oracle.JOURNAL_CLASSES)]))

    add("every-audit-code-in-the-window",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst,
               audit_rows=[audit(START + 4 * BUCKET, "rejected", code)
                           for code in oracle.JOURNAL_AUDIT_CODES]
               + [audit(START + 5 * BUCKET, "gap", "sequence_gap")]))

    add("udp-probe-failure",
        bundle(samples=drop,
               probe_rows=probes_every_bucket(
                   10, lambda i: {} if i < 5 else
                   {"udp": ("failed", "timeout")}),
               journal_events=burst))

    # -- the guarded paths: what a positive attribution still refuses --------
    add("reality-with-unattributed-errors",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=burst + [journal(START + 5 * BUCKET + 6.0,
                                               cls="other", proto="OTHER",
                                               n=9)]))
    add("reality-without-any-negative",
        bundle(samples=drop, journal_events=burst,
               reader={"status": "disabled"}))
    add("reality-without-probe-rows",
        bundle(samples=drop, journal_events=burst))

    # -- shared impact with no positive contemporaneous proof ---------------
    add("shared-impact-unproven-negatives",
        bundle(samples=both_drop,
               probe_rows=probes_every_bucket(
                   10, lambda i: {"dns": ("failed", "tls_failed"),
                                  "https": ("failed", "unavailable"),
                                  "egress": ("failed", "parse_failed")}),
               journal_events=both_burst))

    # -- collector stale is a process signal, not a client drop ------------
    collector = samples_every_bucket(10, lambda i: (10, 6, 4, 0))
    for row in collector:
        if row["epoch"] >= START + 5 * BUCKET:
            row["collector_stale"] = 1
    add("collector-stale",
        bundle(samples=collector, probe_rows=healthy_probes(10)))

    add("count-drop-with-probe-health-only",
        bundle(samples=drop, probe_rows=healthy_probes(10),
               journal_events=[journal(START + 5 * BUCKET + 1.0,
                                       cls="quic_error", proto="Hysteria2",
                                       n=9)]))

    return out


# ---------------------------------------------------------------------------
# refusals: every shape the boundary must refuse, and nothing else
# ---------------------------------------------------------------------------


def refusals():
    good = bundle(buckets=4, samples=steady(4), probe_rows=healthy_probes(4))
    out = []

    def add(name, doc):
        out.append({"name": name, "bundle": doc})

    add("not-an-object", ["window"])
    add("unknown-section", dict(good, extra=[]))
    add("missing-window", {k: v for k, v in good.items() if k != "window"})
    add("window-not-an-object", dict(good, window=[0, 60]))
    add("window-extra-key", dict(good, window=dict(window(4), extra=1.0)))
    add("window-unaligned",
        dict(good, window={"start_epoch": START + 1.0,
                           "end_epoch": START + 241.0}))
    add("window-too-short",
        dict(good, window={"start_epoch": START, "end_epoch": START + 30.0}))
    add("window-too-long",
        dict(good, window={"start_epoch": START,
                           "end_epoch": START + 61 * BUCKET}))
    add("window-inverted",
        dict(good, window={"start_epoch": START + 60.0, "end_epoch": START}))
    add("window-negative",
        dict(good, window={"start_epoch": -60.0, "end_epoch": START}))
    add("window-nan",
        dict(good, window={"start_epoch": float("nan"),
                           "end_epoch": START + 240.0}))
    add("window-bool",
        dict(good, window={"start_epoch": True, "end_epoch": START + 240.0}))
    add("section-not-a-list", dict(good, samples={"epoch": 1}))
    add("section-too-many-rows", dict(good, samples=[None] * 2001))
    add("row-not-an-object", dict(good, samples=[1]))
    add("row-extra-key", dict(good, samples=[dict(sample(START + 1.0), extra=1)]))
    add("row-missing-needed-key",
        dict(good, samples=[{"epoch": START + 1.0, "collector_stale": 0,
                             "api_status": None,
                             "total_active_connections": 1}]))
    add("row-outside-window", dict(good, samples=[sample(START + 240.0)]))
    add("row-epoch-not-a-number",
        dict(good, samples=[dict(sample(START + 1.0), epoch="x")]))
    add("row-count-negative",
        dict(good, samples=[dict(sample(START + 1.0),
                                 total_active_connections=-1)]))
    add("row-count-float",
        dict(good, samples=[dict(sample(START + 1.0),
                                 total_active_connections=3.0)]))
    add("row-count-bool",
        dict(good, samples=[dict(sample(START + 1.0),
                                 total_active_connections=True)]))
    add("row-flag-not-binary",
        dict(good, samples=[dict(sample(START + 1.0), collector_stale=2)]))
    add("row-api-junk",
        dict(good, samples=[dict(sample(START + 1.0), api_status="WAT")]))
    add("health-missing-key",
        dict(good, health={"enabled": True, "degraded": False}))
    add("health-code-junk",
        dict(good, health={"enabled": True, "degraded": False,
                           "last_error_code": "nope"}))
    add("health-enabled-not-bool",
        dict(good, health={"enabled": 1, "degraded": False,
                           "last_error_code": None}))
    add("reader-status-junk", dict(good, reader={"status": "sometimes"}))
    add("probe-ok-with-code",
        dict(good, probe_rows=[dict(probe(START + 1.0),
                                    dns_error_code="timeout")]))
    add("probe-failed-with-none",
        dict(good, probe_rows=[dict(probe(START + 1.0), dns_status="failed")]))
    add("probe-change-junk",
        dict(good, probe_rows=[dict(probe(START + 1.0),
                                    egress_change="maybe")]))
    add("journal-port-float",
        dict(good, journal_events=[dict(journal(START + 1.0), port=443.0)]))
    add("journal-port-out-of-range",
        dict(good, journal_events=[dict(journal(START + 1.0), port=70000)]))
    add("journal-none-with-port",
        dict(good, journal_events=[journal(START + 1.0, dcls="NONE",
                                           port=443)]))
    add("journal-dcls-without-port",
        dict(good, journal_events=[journal(START + 1.0, dcls="https443",
                                           port=0)]))
    add("journal-cls-junk",
        dict(good, journal_events=[dict(journal(START + 1.0), cls="explode")]))
    add("journal-n-zero", dict(good, journal_events=[journal(START + 1.0, n=0)]))
    add("audit-kind-junk",
        dict(good, audit=[dict(audit(START + 1.0), kind="maybe")]))
    add("audit-code-junk",
        dict(good, audit=[dict(audit(START + 1.0), code="nope")]))
    add("device-reason-junk",
        dict(good, device_states=[dict(device(START + 1.0), reason="maybe")]))
    add("device-active-negative",
        dict(good, device_states=[dict(device(START + 1.0),
                                       active_connections=-2)]))
    add("two-sections-wrong-at-once",
        dict(good, reader={"status": "sometimes"},
             audit=[dict(audit(START + 1.0), code="nope")]))
    add("row-outside-and-bad-shape",
        dict(good, samples=[sample(START + 240.0),
                            dict(sample(START + 1.0), extra=1)]))
    return out


# ---------------------------------------------------------------------------
# the vocabularies themselves, and the positional bitsets built from them
# ---------------------------------------------------------------------------


def vocab():
    evidence = sorted(oracle.EVIDENCE_TOKENS)
    unknown = sorted(oracle.UNKNOWN_TOKENS)
    evidence_bits = [{"token": token,
                      "bits": oracle.evidence_to_bits((token,))}
                     for token in evidence]
    unknown_bits = [{"token": token,
                     "bits": oracle.unknown_to_bits((token,))}
                    for token in unknown]
    decode = [{"bits": value, "evidence": oracle.bits_to_evidence(value)}
              for value in (0, 1, 2, 3, 7, (1 << 45) - 1, 1 << 45, -1, 1 << 62)]
    decode_unknown = [{"bits": value, "unknown": oracle.bits_to_unknown(value)}
                      for value in (0, 1, (1 << 28) - 1, 1 << 28, -1)]
    return {
        "evidence": evidence,
        "unknown": unknown,
        "evidence_bits": evidence_bits,
        "unknown_bits": unknown_bits,
        "decode": decode,
        "decode_unknown": decode_unknown,
        "rejected_encodings": [
            {"tokens": ["not_a_token"], "evidence": oracle.evidence_to_bits(
                ("not_a_token",))},
            {"tokens": ["no_anomaly", "not_a_token"],
             "evidence": oracle.evidence_to_bits(("no_anomaly", "not_a_token"))},
            {"tokens": ["no_anomaly", 7], "evidence": oracle.evidence_to_bits(
                ("no_anomaly", 7))},
            {"tokens": "no_anomaly", "evidence": oracle.evidence_to_bits(
                "no_anomaly")},
        ],
        "categories": list(oracle.CATEGORIES),
        "emittable": list(oracle.EMITTABLE_CATEGORIES),
        "statuses": list(oracle.STATUSES),
    }


# JSON has no NaN or Infinity, and Python's encoder emits them as bare tokens that
# no strict parser accepts. The corpus therefore carries them as a tagged object and
# the Go side substitutes the real value before classifying, so the refusal is still
# exercised against a genuine non-finite number.
def encode_nonfinite(value):
    if isinstance(value, float):
        if value != value:
            return {"$float": "nan"}
        if value == float("inf"):
            return {"$float": "inf"}
        if value == float("-inf"):
            return {"$float": "-inf"}
        return value
    if isinstance(value, dict):
        return {key: encode_nonfinite(member) for key, member in value.items()}
    if isinstance(value, (list, tuple)):
        return [encode_nonfinite(member) for member in value]
    return value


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
    cases = []
    for item in scenarios() + refusals():
        bundle = item["bundle"]
        detection = oracle.detect(bundle)
        cases.append({
            "name": item["name"],
            "bundle": encode_nonfinite(bundle),
            "classification": detection.classification.to_dict(),
            "detection": {
                "indices": list(detection.anomaly_bucket_indices),
                "first": detection.first_signal_epoch,
                "last": detection.last_signal_epoch,
            },
        })
    corpus = {
        "provenance": {"python": "%d.%d" % sys.version_info[:2], "sources": hashes},
        "vocab": vocab(),
        "cases": cases,
    }
    emit(json.dumps(corpus, indent=1, sort_keys=True, ensure_ascii=True))


if __name__ == "__main__":
    main()
