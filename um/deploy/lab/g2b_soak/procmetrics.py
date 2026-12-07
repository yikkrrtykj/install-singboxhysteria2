#!/usr/bin/env python3
"""Per-process metric sampling from ``/proc`` for the active data-plane soak.

Everything in this module is read-only and stdlib-only. It samples the FORMAL
service process (``um-monitor-service``) -- and, only for the diagnostic
comparison lane, the Python ``monitor-v2`` process:

* CPU: ``utime``/``stime`` from ``/proc/<pid>/stat`` fields 14/15 (clock ticks),
  converted with ``SC_CLK_TCK`` and reported both as cumulative seconds and as a
  delta since the previous sample. This is the same convention the accepted
  64-minute service soak used (``docs/um/um-127/conformance/g2b-b2-soak/
  samples.jsonl``: ``cpu_total_seconds`` + ``cpu_delta_seconds``), except that
  this lane reads utime/stime separately as the task requires.
* RSS: ``VmRSS`` and ``VmHWM`` from ``/proc/<pid>/status``.
* File descriptors: one entry per open FD under ``/proc/<pid>/fd`` (the 64-minute
  evidence called this ``handles``; this lane records it as ``fds`` and also
  keeps ``handles`` as an alias so the two evidence sets can be compared).
* OS threads: the ``Threads`` field from ``/proc/<pid>/status``.
* Block I/O: ``read_bytes``/``write_bytes`` from ``/proc/<pid>/io``.

GOROUTINE COUNT -- stated honestly
----------------------------------
The task asks for a goroutine count "exposed via a status endpoint or a
/proc-based estimate". The formal service in this tree does NOT expose one:
``um/cmd/um-monitor-service`` mounts no ``/debug/pprof`` handler and no
diagnostics route returns ``runtime.NumGoroutine()``
(``um/internal/monitorservice/surface_timeline.go`` projects history rows and
closed status maps only), so ``/proc`` -- which knows OS threads, not Go
goroutines -- cannot measure it either. Adding a status field would be a Go
change, and this lane is not allowed to modify existing files.

The driver therefore:
  * records the OS thread count as the closest /proc-visible proxy per minute,
  * records ``goroutines: null`` with an explicit
    ``goroutine_source: "unavailable"`` marker, and
  * reports the missing Go status endpoint as a blocker (see
    ``GOROUTINE_BLOCKER`` below and the final report's ``blockers`` section).

A goroutine count must never be fabricated: a wrong number is worse evidence
than an absent one.
"""

from __future__ import annotations

import os
import time

# Kept as a module constant so the driver can copy it into the report and the
# workflow reviewer sees the exact limitation next to the numbers.
GOROUTINE_BLOCKER = (
    "goroutine count is not exposed by um-monitor-service: main.go mounts no "
    "net/http/pprof handler and no status route returns runtime.NumGoroutine(); "
    "/proc only exposes OS threads. Measured proxy: /proc/<pid>/status Threads. "
    "Required Go change: a loopback-only diagnostics field (e.g. "
    "GET /api/v1/diagnostics/runtime returning {\"goroutines\": N}) or a "
    "pprof/debug endpoint. Until then this lane records goroutines=null rather "
    "than a fabricated value."
)

_CLK_TCK = None
_PAGE_SIZE = None


def _clock_ticks():
    global _CLK_TCK
    if _CLK_TCK is None:
        try:
            _CLK_TCK = int(os.sysconf("SC_CLK_TCK"))
        except (ValueError, OSError, AttributeError):
            _CLK_TCK = 100  # the Linux default; /proc stat is documented in ticks
    return _CLK_TCK


def _page_size():
    global _PAGE_SIZE
    if _PAGE_SIZE is None:
        try:
            _PAGE_SIZE = int(os.sysconf("SC_PAGE_SIZE"))
        except (ValueError, OSError, AttributeError):
            _PAGE_SIZE = 4096
    return _PAGE_SIZE


def _read(path):
    try:
        with open(path, "rb") as handle:
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return None


def read_stat(pid):
    """Parse ``/proc/<pid>/stat``; returns None when the process is gone.

    The comm field can contain spaces and parentheses, so the split happens
    after the LAST ``)``; field numbering follows ``proc(5)`` (field 3 is the
    first token after the comm).
    """
    raw = _read("/proc/%d/stat" % int(pid))
    if raw is None:
        return None
    try:
        tail = raw[raw.rfind(")") + 2:].split()
        ticks = _clock_ticks()
        return {
            "state": tail[0],
            "utime_seconds": round(int(tail[11]) / float(ticks), 6),
            "stime_seconds": round(int(tail[12]) / float(ticks), 6),
            "threads": int(tail[17]),
            "starttime_ticks": int(tail[19]),
            "vsize_bytes": int(tail[20]),
            "rss_pages": int(tail[21]),
        }
    except (IndexError, ValueError):
        return None


def read_status(pid):
    """Parse the fields of ``/proc/<pid>/status`` this lane records."""
    raw = _read("/proc/%d/status" % int(pid))
    if raw is None:
        return None
    values = {}
    for line in raw.splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        values[key.strip()] = value.strip()
    out = {}
    for key, field in (("VmRSS", "rss_kb"), ("VmHWM", "rss_peak_kb"),
                       ("VmSize", "vsize_kb"), ("Threads", "threads")):
        try:
            out[field] = int(values[key].split()[0])
        except (KeyError, IndexError, ValueError):
            out[field] = None
    return out


def read_io(pid):
    """Read /proc/<pid>/io counters (None if the kernel/user denies access)."""
    raw = _read("/proc/%d/io" % int(pid))
    if raw is None:
        return None
    values = {}
    for line in raw.splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        try:
            values[key.strip()] = int(value.strip())
        except ValueError:
            continue
    return {
        "rchar": values.get("rchar"),
        "wchar": values.get("wchar"),
        "read_bytes": values.get("read_bytes"),
        "write_bytes": values.get("write_bytes"),
    }


def count_fds(pid):
    """Number of open file descriptors, or None when the process is gone."""
    try:
        return len(os.listdir("/proc/%d/fd" % int(pid)))
    except OSError:
        return None


def read_smaps_rollup(pid):
    """Pss/Private_Dirty rollup when the kernel provides it (diagnostic extra)."""
    raw = _read("/proc/%d/smaps_rollup" % int(pid))
    if raw is None:
        return None
    values = {}
    for line in raw.splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        try:
            values[key.strip()] = int(value.split()[0])
        except (ValueError, IndexError):
            continue
    return {"pss_kb": values.get("Pss"), "private_dirty_kb": values.get("Private_Dirty")}


class ProcessSampler(object):
    """Stateful per-process sampler: keeps the previous CPU reading for deltas."""

    def __init__(self, pid, name, clock=None):
        self.pid = int(pid)
        self.name = name
        self._prev_cpu = None
        self._prev_epoch = None
        self._clock = clock or time.time

    def sample(self):
        """One process observation. Never raises; ``alive`` says what was seen."""
        epoch = self._clock()
        stat = read_stat(self.pid)
        if stat is None:
            return {
                "process": self.name, "pid": self.pid, "epoch": epoch,
                "alive": False, "rss_bytes": None, "rss_peak_bytes": None,
                "fds": None, "threads": None,
                "goroutines": None,
                "goroutine_source": "unavailable (see report.blockers)",
                "cpu_utime_seconds": None, "cpu_stime_seconds": None,
                "cpu_total_seconds": None, "cpu_delta_seconds": None,
            }
        status = read_status(self.pid) or {}
        io = read_io(self.pid)
        cpu_total = stat["utime_seconds"] + stat["stime_seconds"]
        delta = None
        if self._prev_cpu is not None and epoch > self._prev_epoch:
            delta = round(cpu_total - self._prev_cpu, 6)
            if delta < 0:  # a restarted PID cannot carry a negative delta
                delta = None
        self._prev_cpu = cpu_total
        self._prev_epoch = epoch
        rss_kb = status.get("rss_kb")
        peak_kb = status.get("rss_peak_kb")
        return {
            "process": self.name,
            "pid": self.pid,
            "epoch": epoch,
            "alive": True,
            "state": stat["state"],
            "rss_bytes": (rss_kb * 1024) if rss_kb is not None else None,
            "rss_peak_bytes": (peak_kb * 1024) if peak_kb is not None else None,
            "vsize_bytes": (status.get("vsize_kb") or 0) * 1024 or None,
            "fds": count_fds(self.pid),
            "threads": stat["threads"],
            # goroutines is deliberately null; the OS thread count is the only
            # /proc-visible proxy and must not be relabelled as a goroutine count.
            "goroutines": None,
            "goroutine_source": "unavailable (no Go status endpoint; /proc "
                                "exposes OS threads only)",
            "cpu_utime_seconds": stat["utime_seconds"],
            "cpu_stime_seconds": stat["stime_seconds"],
            "cpu_total_seconds": round(cpu_total, 6),
            "cpu_delta_seconds": delta,
            "io": io,
        }


def open_process_samplers(targets):
    """Build ProcessSamplers from a ``{name: pid}`` mapping (ordered)."""
    return [ProcessSampler(pid, name) for name, pid in targets.items()]
