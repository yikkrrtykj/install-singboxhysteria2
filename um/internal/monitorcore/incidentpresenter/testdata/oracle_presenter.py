"""Differential harness for the REAL monitor-v2 incident presenter.

Reads one JSON request on stdin and writes the oracle's answers on stdout. It is
used only by the Go package's differential test; it is not part of the shipped
Python service and adds no route or behaviour.

The Go test locates the checkout via UM_MONITOR_V2 and skips when a usable
Python 3 interpreter is not available.
"""

import json
import os
import sys

sys.path.insert(0, os.environ["UM_MONITOR_V2"])

from web import incident_presenter as presenter  # noqa: E402

request = json.load(sys.stdin)

evidence = []
for value in request["evidence_bits"]:
    tokens = presenter.bits_to_evidence(value)
    evidence.append({"valid": tokens is not None,
                     "tokens": None if tokens is None else list(tokens)})

unknown = []
for value in request["unknown_bits"]:
    tokens = presenter.bits_to_unknown(value)
    unknown.append({"valid": tokens is not None,
                    "tokens": None if tokens is None else list(tokens)})

evidence_texts = [presenter.evidence_texts(tokens)
                  for tokens in request["evidence_texts"]]
unknown_texts = [presenter.unknown_texts(tokens)
                 for tokens in request["unknown_texts"]]
markers = [presenter.marker_label(kind) for kind in request["markers"]]
summaries = [presenter.summarize(case["incident"], case["unknown_tokens"])
             for case in request["summaries"]]

json.dump({
    "vocab": {
        "evidence": list(presenter.EVIDENCE_TOKEN_ORDER),
        "unknown": list(presenter.UNKNOWN_TOKEN_ORDER),
        "markers": list(presenter.MARKER_KINDS),
    },
    "evidence": evidence,
    "unknown": unknown,
    "evidence_texts": evidence_texts,
    "unknown_texts": unknown_texts,
    "markers": markers,
    "summaries": summaries,
}, sys.stdout)
