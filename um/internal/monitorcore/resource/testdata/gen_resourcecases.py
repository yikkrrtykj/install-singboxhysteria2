"""Generate the host-evidence differential corpus from the REAL oracle.

The oracle is driven through its own injectable seams -- `HostReader(proc_root=...)`
and the `runner` argument -- so every parser is exercised by the shipped code path
rather than by calling a private helper only the tests use.

    python gen_resourcecases.py > resourcecases.json
"""

import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "monitor-v2"))

from web import host_evidence as oracle                 # noqa: E402

SOURCES = ["web/host_evidence.py"]

RUN = "0123456789abcdef0123456789abcdef"
BOOT_UUID = "3f2a1b4c-5d6e-7f80-9a1b-2c3d4e5f6a7b"
OTHER_BOOT = "00000000-1111-2222-3333-444444444444"
EPOCH = 1756999980.0

PROC_FILES = {
    "boot": "sys/kernel/random/boot_id",
    "stat": "stat",
    "meminfo": "meminfo",
    "loadavg": "loadavg",
    "filenr": "sys/fs/file-nr",
    "conntrack_count": "sys/net/netfilter/nf_conntrack_count",
    "conntrack_max": "sys/net/netfilter/nf_conntrack_max",
}

GOOD_STAT = ("cpu  100 0 100 800 0 0 0 0 0 0\n"
             "cpu0 50 0 50 400 0 0 0 0 0 0\n"
             "intr 1 2 3\n")
# A second cpu line whose counters have ADVANCED, which is the only way a delta can
# exist: the same file read twice proves nothing.
GOOD_STAT_LATER = ("cpu  200 0 200 1400 0 0 0 0 0 0\n"
                   "cpu0 100 0 100 700 0 0 0 0 0 0\n"
                   "intr 1 2 3\n")
GOOD_MEMINFO = ("MemTotal:       16000000 kB\n"
                "MemFree:         1000000 kB\n"
                "MemAvailable:    4000000 kB\n"
                "Buffers:          100000 kB\n")
GOOD_LOADAVG = "0.42 0.31 0.25 1/345 6789\n"
GOOD_FILENR = "1600\t0\t9223372036854775807\n"
GOOD_CONNTRACK = ("120", "65536")
GOOD_SYSTEMCTL = (
    "ActiveState=active\n"
    "MainPID=1234\n"
    "NRestarts=2\n"
    "ExecMainStartTimestampMonotonic=987654321\n")


class Result:
    """The shape subprocess.run returns, reduced to what the reader reads."""

    def __init__(self, stdout, returncode=0):
        self.stdout = stdout
        self.returncode = returncode


def fixture(files=None, systemctl=None, boot=True):
    """One /proc tree plus one systemctl answer."""
    files = dict(files or {})
    tree = {
        "boot": files.get("boot", BOOT_UUID if boot else None),
        "stat": files.get("stat", GOOD_STAT),
        "meminfo": files.get("meminfo", GOOD_MEMINFO),
        "loadavg": files.get("loadavg", GOOD_LOADAVG),
        "filenr": files.get("filenr", GOOD_FILENR),
        "conntrack_count": files.get("conntrack_count", GOOD_CONNTRACK[0]),
        "conntrack_max": files.get("conntrack_max", GOOD_CONNTRACK[1]),
    }
    return {"files": tree,
            "systemctl": systemctl if systemctl is not None else GOOD_SYSTEMCTL}


def write_tree(root, files):
    for key, value in files.items():
        if value is None:
            continue
        path = os.path.join(root, PROC_FILES[key])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="ascii") as handle:
            handle.write(value)


def sample_rows(case):
    """Run the oracle reader over one fixture, once per requested sample."""
    rows = []
    with tempfile.TemporaryDirectory() as root:
        write_tree(root, case["files"])
        answer = case["systemctl"]
        runner = lambda *args, **kwargs: Result(
            answer.encode("ascii") if isinstance(answer, str) else answer)
        reader = oracle.HostReader(root, proc_root=root, runner=runner)
        for index, epoch in enumerate(case["epochs"]):
            if index == 1 and case.get("files_second"):
                write_tree(root, case["files_second"])
            rows.append(reader.sample(epoch, case.get("run", RUN)))
    return rows


# ---------------------------------------------------------------------------
# reader fixtures: one per way a source can be wrong
# ---------------------------------------------------------------------------


def reader_cases():
    out = []

    def add(name, files=None, systemctl=None, epochs=(EPOCH,), boot=True,
            run=RUN, files_second=None):
        case = {"name": name, "epochs": list(epochs), "run": run,
                **fixture(files, systemctl, boot)}
        if files_second:
            case["files_second"] = files_second
        out.append(case)

    add("healthy", epochs=(EPOCH, EPOCH + 10.0),
        files_second={"stat": GOOD_STAT_LATER})
    add("no-sources-at-all", boot=False, files={
        "stat": None, "meminfo": None, "loadavg": None, "filenr": None,
        "conntrack_count": None, "conntrack_max": None}, systemctl="")
    add("boot-id-not-a-uuid", files={"boot": "not-a-uuid\n"})
    add("boot-id-uppercase", files={"boot": BOOT_UUID.upper() + "\n"})
    add("boot-id-trailing-space", files={"boot": "  " + BOOT_UUID + "  \n"})
    add("systemctl-extra-property", systemctl=GOOD_SYSTEMCTL + "FragmentPath=/x\n")
    add("systemctl-missing-property",
        systemctl="ActiveState=active\nMainPID=1\nNRestarts=0\n")
    add("systemctl-duplicate-property",
        systemctl="ActiveState=active\nActiveState=active\nMainPID=1\n"
                  "NRestarts=0\nExecMainStartTimestampMonotonic=1\n")
    add("systemctl-unknown-state",
        systemctl="ActiveState=starting\nMainPID=1\nNRestarts=0\n"
                  "ExecMainStartTimestampMonotonic=1\n")
    add("systemctl-negative-pid",
        systemctl="ActiveState=active\nMainPID=-1\nNRestarts=0\n"
                  "ExecMainStartTimestampMonotonic=1\n")
    add("systemctl-huge-restarts",
        systemctl="ActiveState=active\nMainPID=1\nNRestarts=4294967296\n"
                  "ExecMainStartTimestampMonotonic=1\n")
    add("systemctl-non-numeric",
        systemctl="ActiveState=active\nMainPID=x\nNRestarts=0\n"
                  "ExecMainStartTimestampMonotonic=1\n")
    add("systemctl-banner", systemctl="Failed to connect to bus\n")
    add("cpu-short-line", files={"stat": "cpu  1 2 3\n"})
    add("cpu-wrong-label", files={"stat": "cpu0  1 2 3 4 5 6 7 8\n"})
    add("cpu-negative-tick", files={"stat": "cpu  1 2 3 -4 5 6 7 8\n"})
    add("cpu-non-numeric", files={"stat": "cpu  1 2 3 x 5 6 7 8\n"})
    add("meminfo-wrong-unit",
        files={"meminfo": "MemTotal: 1000 MB\nMemAvailable: 500 MB\n"})
    add("meminfo-missing-available", files={"meminfo": "MemTotal: 1000 kB\n"})
    add("meminfo-available-above-total",
        files={"meminfo": "MemTotal: 1000 kB\nMemAvailable: 2000 kB\n"})
    add("meminfo-zero-total",
        files={"meminfo": "MemTotal: 0 kB\nMemAvailable: 0 kB\n"})
    add("loadavg-not-a-number", files={"loadavg": "load high\n"})
    add("loadavg-empty", files={"loadavg": ""})
    add("loadavg-above-ceiling", files={"loadavg": "70000.0 0 0\n"})
    add("filenr-two-fields", files={"filenr": "1600\t0\n"})
    add("filenr-used-above-max", files={"filenr": "2000\t0\t1000\n"})
    add("filenr-zero-max", files={"filenr": "10\t0\t0\n"})
    add("conntrack-count-above-max", files={"conntrack_count": "70000"})
    add("conntrack-zero-max", files={"conntrack_max": "0"})
    add("conntrack-junk", files={"conntrack_count": "lots"})
    # CPU delta refusals: each is a pair of samples with one thing wrong.
    add("cpu-delta-ok", epochs=(EPOCH, EPOCH + 10.0),
        files_second={"stat": GOOD_STAT_LATER})
    add("cpu-delta-idle-only", epochs=(EPOCH, EPOCH + 10.0),
        files_second={"stat": "cpu  100 0 100 1800 0 0 0 0 0 0\n"})
    add("cpu-delta-boot-changed", epochs=(EPOCH, EPOCH + 10.0),
        files_second={"boot": OTHER_BOOT, "stat": GOOD_STAT_LATER})
    add("cpu-delta-second-read-failed", epochs=(EPOCH, EPOCH + 10.0),
        files_second={"stat": None})
    add("cpu-delta-gap-too-long", epochs=(EPOCH, EPOCH + 26.0),
        files_second={"stat": GOOD_STAT_LATER})
    add("cpu-delta-counters-backwards", epochs=(EPOCH, EPOCH + 10.0),
        files_second={"stat": "cpu  50 0 50 400 0 0 0 0 0 0\n"})
    add("cpu-delta-no-boot", boot=False, epochs=(EPOCH, EPOCH + 10.0),
        files_second={"stat": GOOD_STAT_LATER})
    add("cpu-delta-same-instant", epochs=(EPOCH, EPOCH))
    # iowait must count as idle. Every other fixture leaves field 5 at zero, which
    # makes "idle = user+system idle" and "idle = idle only" indistinguishable -- so
    # this pair is the only case that can tell them apart.
    add("cpu-delta-iowait-is-idle", epochs=(EPOCH, EPOCH + 10.0),
        files={"stat": "cpu  100 0 100 800 50 0 0 0 0 0\n"},
        files_second={"stat": "cpu  200 0 200 1400 100 0 0 0 0 0\n"})
    return out


# ---------------------------------------------------------------------------
# summarize: the window projection, including every availability word
# ---------------------------------------------------------------------------


def row(epoch, run=RUN, boot="a" * 64, state="active", pid=1234, restarts=0,
        start_us=1000, cpu=None, memory=None, load=None, disk=None, fd=None,
        conntrack=None):
    # boot is passed through verbatim: a summarize grid may only be fed rows the
    # store could actually contain, and `valid()` admits a 64-hex digest or null.
    # An empty string is neither, so "no boot identity" must be spelled null.
    return {"epoch": epoch, "run": run,
            "boot": boot,
            "service_state": state, "pid": pid, "restarts": restarts,
            "start_us": start_us, "cpu_percent": cpu, "memory_percent": memory,
            "load_1m": load, "disk_percent": disk, "fd_percent": fd,
            "conntrack_percent": conntrack}


def steady_rows(start, count, step=10.0, **kwargs):
    return [row(start + index * step, **kwargs) for index in range(count)]


def summarize_cases():
    start, end = EPOCH, EPOCH + 600.0
    cutoff = start - 1000.0
    cases = []

    def add(name, rows, truncated=False, window=(start, end), horizon=cutoff):
        cases.append({"name": name, "rows": rows, "start": window[0],
                      "end": window[1], "truncated": truncated,
                      "cutoff": horizon})

    add("no-records", [])
    add("complete-window", steady_rows(start, 61))
    add("gap-in-the-middle",
        steady_rows(start, 30) + steady_rows(start + 400.0, 21))
    add("run-changed-mid-window",
        steady_rows(start, 30) + steady_rows(start + 300.0, 31, run="f" * 32))
    add("boot-changed-mid-window",
        steady_rows(start, 30)
        + steady_rows(start + 300.0, 31, boot="b" * 64))
    add("no-boot-identity", steady_rows(start, 61, boot=None))
    add("truncated-read", steady_rows(start, 61), truncated=True)
    add("starts-before-retention", steady_rows(start + 200.0, 41),
        horizon=start + 100.0)
    add("starts-late", steady_rows(start + 100.0, 51))
    add("ends-early", steady_rows(start, 50))
    add("restarts-increase", [
        row(start + index * 10.0, restarts=index) for index in range(61)])
    add("restart-counter-reset",
        [row(start + index * 10.0, restarts=3 if index < 30 else 0)
         for index in range(61)])
    add("process-replaced",
        [row(start + index * 10.0, pid=1 if index < 30 else 2)
         for index in range(61)])
    add("start-us-changed",
        [row(start + index * 10.0, start_us=1000 if index < 30 else 2000)
         for index in range(61)])
    add("service-inactive",
        steady_rows(start, 61, state="inactive"))
    add("service-reloading",
        steady_rows(start, 61, state="reloading"))
    add("service-state-absent",
        [row(start + index * 10.0, state=None, pid=None, restarts=None,
             start_us=None) for index in range(61)])
    add("resources-measured",
        [row(start + index * 10.0, cpu=float(index % 50),
             memory=float(index % 70), load=float(index) / 10.0,
             disk=12.5, fd=3.0, conntrack=1.5) for index in range(61)])
    add("resources-partly-measured",
        [row(start + index * 10.0, cpu=float(index) if index % 2 else None,
             load=None) for index in range(61)])
    return cases


# ---------------------------------------------------------------------------
# valid(): the row admission grid
# ---------------------------------------------------------------------------


def valid_cases():
    good = row(EPOCH, cpu=12.5, load=0.5)
    out = []

    def add(name, value):
        out.append({"name": name, "row": value, "valid": oracle.valid(value)})

    add("good", good)
    add("good-minimal", {"epoch": EPOCH, "run": RUN, "boot": None,
                         "service_state": None, "pid": None, "restarts": None,
                         "start_us": None, "cpu_percent": None,
                         "memory_percent": None, "load_1m": None,
                         "disk_percent": None, "fd_percent": None,
                         "conntrack_percent": None})
    add("extra-key", dict(good, extra=1))
    add("missing-key", {k: v for k, v in good.items() if k != "cpu_percent"})
    add("epoch-negative", dict(good, epoch=-1.0))
    add("epoch-bool", dict(good, epoch=True))
    add("epoch-above-ceiling", dict(good, epoch=9007199254740992.0))
    add("run-uppercase", dict(good, run=RUN.upper()))
    add("run-short", dict(good, run=RUN[:-1]))
    add("run-not-hex", dict(good, run="z" * 32))
    add("boot-short", dict(good, boot="a" * 63))
    add("boot-not-hex", dict(good, boot="g" * 64))
    add("state-unknown", dict(good, service_state="starting"))
    add("pid-without-state", dict(good, service_state=None))
    add("pid-negative", dict(good, pid=-1))
    add("pid-float", dict(good, pid=1234.0))
    add("pid-above-bound", dict(good, pid=2147483648))
    add("restarts-above-bound", dict(good, restarts=4294967296))
    add("cpu-above-100", dict(good, cpu_percent=100.5))
    add("cpu-negative", dict(good, cpu_percent=-0.1))
    add("load-above-ceiling", dict(good, load_1m=65536.5))
    add("load-negative", dict(good, load_1m=-1.0))
    add("disk-nan", dict(good, disk_percent=float("nan")))
    add("cpu-string", dict(good, cpu_percent="12.5"))
    return out


# ---------------------------------------------------------------------------
# JSON cannot carry NaN, so a non-finite value travels as a tagged object and the Go
# side substitutes the real value before validating. The refusal is still exercised
# against a genuine non-finite number rather than against a string that merely looks
# like one.
# ---------------------------------------------------------------------------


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

    readers = []
    for case in reader_cases():
        rows = sample_rows(case)
        # disk_percent is os.statvfs(data_dir) -- a live measurement of the host
        # that ran the generator, not a function of the fixture. Storing it would
        # make the corpus unreproducible: a Windows generator records null (no
        # statvfs) where a Linux one records a percentage, and two Linux hosts
        # disagree by a few bytes because their free-space figures differ. The
        # column is therefore excluded here and pinned live instead, by
        # TestDiskPercentMatchesStatfs. The Go comparison deletes the same column.
        for row in rows:
            row.pop("disk_percent", None)
        readers.append({"name": case["name"],
                        "files": case["files"],
                        "files_second": case.get("files_second"),
                        "systemctl": case["systemctl"],
                        "epochs": case["epochs"],
                        "run": case["run"],
                        "rows": rows})

    summaries = []
    for case in summarize_cases():
        result = oracle.summarize(case["rows"], case["start"], case["end"],
                                  case["truncated"], case["cutoff"])
        summaries.append(dict(case, summary=result))

    corpus = {
        "provenance": {
            "python": "%d.%d" % sys.version_info[:2],
            "sources": hashes,
            # Named, not silently absent: a reader of this file must be able to tell
            # a column that was dropped on purpose from one that was forgotten.
            "excluded": {"readers.rows": ["disk_percent"]},
        },
        "constants": {"cadence": oracle.CADENCE, "retention": oracle.RETENTION,
                      "max_rows": oracle.MAX_ROWS, "read_limit": oracle.READ_LIMIT,
                      "max_gap": oracle.MAX_GAP, "states": sorted(oracle.STATES),
                      "resources": list(oracle.RESOURCES),
                      "fields": list(oracle.FIELDS), "ddl": oracle.DDL},
        "readers": readers,
        "summaries": summaries,
        "valid": valid_cases(),
    }
    emit(json.dumps(encode_nonfinite(corpus), indent=1, sort_keys=True,
                    ensure_ascii=True))


if __name__ == "__main__":
    main()
