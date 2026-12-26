"""Differential harness for the REAL monitor-v2 incident remote-evidence reader.

Reads one JSON request on stdin (a list of fake-plane cases) and writes the
oracle's response documents, read bounds and call counts on stdout. It is used
only by the Go package's differential test; it is not part of the shipped Python
service.

The fake plane reproduces exactly the call surface incident_remote.py consumes:
registry.live(), plane.status() and plane.read_samples(start, end, limit=...).
"""

import json
import os
import sys
from contextlib import contextmanager

sys.path.insert(0, os.environ["UM_MONITOR_V2"])

from web.incident_remote import incident_remote  # noqa: E402
from web.remote_registry import RegistryError  # noqa: E402
from web.remote_store import RemoteStoreError  # noqa: E402


class FakeRegistry:
    """The real registry exposes config_path, so incident_remote fences it."""

    def __init__(self, fence_error):
        self.config_path = "fixture-registry.json"
        self.fence_error = fence_error

    @contextmanager
    def live(self):
        if self.fence_error:
            raise RegistryError("private credential path")
        yield self


class FakePlane:
    def __init__(self, spec):
        self.registry = FakeRegistry(spec.get("fence_error", False))
        self.spec = spec
        self.reads = []
        self.status_calls = 0

    def status(self):
        self.status_calls += 1
        document = self.spec["status"]
        probes = dict(document.get("probes") or {})
        return {
            "status": document["status"],
            "subcode": document.get("subcode"),
            "probes": probes,
            "store": document.get("store"),
        }

    def read_samples(self, start, end, probe_id=None, limit=256):
        self.reads.append({"start": start, "end": end, "limit": limit})
        error = self.spec.get("read_error")
        if error == "registry":
            raise RegistryError("private credential path")
        if error == "store":
            raise RemoteStoreError("private disk path")
        entries = []
        for row in self.spec.get("rows") or []:
            entries.append({
                "sample": row["sample"],
                "mapping_retired": row["mapping_retired"],
                "site_label": row.get("site_label"),
                "path_label": row.get("path_label"),
            })
        return entries


results = []
for case in json.load(sys.stdin)["cases"]:
    spec = case.get("plane")
    plane = None if spec is None else FakePlane(spec)
    try:
        response = incident_remote(plane, case["incident_id"], case["start"],
                                   case["end"], now=case["now"])
    except ValueError:
        results.append({"error": "invalid incident window"})
        continue
    results.append({
        "response": response,
        "reads": [] if plane is None else plane.reads,
        "status_calls": 0 if plane is None else plane.status_calls,
    })

json.dump({"results": results}, sys.stdout)
