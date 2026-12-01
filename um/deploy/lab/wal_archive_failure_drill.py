"""UM-E WAL archive-failure drill: a broken archive_command must be SURFACED and
RETRIED, never silently dropped.

WHY THIS EXISTS
---------------
E2/E3 were marked NOT-RUN for "real disk-full / WAL-archive-failure injection" because it
"needs an isolated volume". The archive-failure half does NOT need a full disk: point
`archive_command` at something that fails and the archiver is exercised for real. This is
the property that makes PITR trustworthy — if a failed segment were dropped, the base
backup would be unrecoverable past that point and nothing would say so.

WHAT IS ASSERTED (on an isolated cluster, fixed ports, no production resource)
------------------------------------------------------------------------------
1. With a deliberately failing `archive_command`, after a forced WAL switch:
   - `pg_stat_archiver.failed_count` increases, and
   - `last_failed_wal` names the segment, i.e. the failure is VISIBLE.
2. The segment is NOT deleted from `pg_wal` — PostgreSQL retains it for retry.
3. After the command is repaired, the archiver RECOVERS on its own:
   - `archived_count` grows, `last_archived_wal` is set, and the retained segment is
     archived — no manual intervention, no lost segment.

The drill does not need superuser DDL beyond ALTER SYSTEM, and never touches a live
Center: it runs its own cluster on its own port and data directory.

Run:  python um/deploy/lab/wal_archive_failure_drill.py
Exit: 0 PASS, 1 FAIL, 2 environment could not run it.
Windows-oriented like pitr_drill.py (uses cmd-style copy in archive_command).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time

PORT = 55442
TMP = os.environ.get("TEMP") or "/tmp"
BIN = os.path.join(TMP, "pg17", "pgsql", "bin")
DATA = os.path.join(TMP, "pgdata-arcfail")
GOOD_ARCHIVE = os.path.join(TMP, "pgwal-archive-arcfail")


def exe(name: str) -> str:
    candidate = os.path.join(BIN, name + (".exe" if os.name == "nt" else ""))
    if os.path.exists(candidate):
        return candidate
    found = shutil.which(name)
    if found:
        return found
    sys.exit("cannot find %s" % name)


def run(args, check=True, timeout=120):
    completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and completed.returncode != 0:
        raise RuntimeError("%s failed (%d): %s %s"
                           % (args[0], completed.returncode,
                              completed.stdout[-300:], completed.stderr[-300:]))
    return completed


def psql(sql: str, check=True) -> str:
    completed = run([exe("psql"), "-h", "127.0.0.1", "-p", str(PORT), "-U", "postgres",
                     "-d", "postgres", "-q", "-t", "-A", "-X", "-c", sql], check=check)
    lines = [ln for ln in completed.stdout.splitlines()
             if ln.strip() and "NOTICE" not in ln]
    return "\n".join(lines).strip()


def scalar(sql: str) -> str:
    return psql(sql).strip()


def wait_ready(seconds=60) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        if run([exe("pg_isready"), "-h", "127.0.0.1", "-p", str(PORT)],
               check=False).returncode == 0:
            return True
        time.sleep(1)
    return False


def start_cluster():
    out = open(os.path.join(DATA, "arc.out"), "wb")
    err = open(os.path.join(DATA, "arc.err"), "wb")
    flags = 0x08000000 if os.name == "nt" else 0
    subprocess.Popen([exe("postgres"), "-D", DATA, "-p", str(PORT),
                      "-c", "listen_addresses=127.0.0.1"],
                     stdout=out, stderr=err, creationflags=flags)


def stop_cluster():
    run([exe("pg_ctl"), "-D", DATA, "-m", "immediate", "stop"], check=False, timeout=120)
    time.sleep(2)


def set_archive(command: str):
    """ALTER SYSTEM then reload, so the change is visible to the archiver."""
    psql("ALTER SYSTEM SET archive_command = %s" % sql_literal(command))
    psql("SELECT pg_reload_conf()")
    time.sleep(2)


def sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def archiver_state() -> dict:
    row = scalar(
        "SELECT archived_count||'|'||failed_count||'|'||"
        "COALESCE(last_archived_wal,'-')||'|'||COALESCE(last_failed_wal,'-') "
        "FROM pg_stat_archiver")
    archived, failed, last_ok, last_failed = (row.split("|") + ["", "", "", ""])[:4]
    return {
        "archived": int(archived or 0),
        "failed": int(failed or 0),
        "last_archived": last_ok or "-",
        "last_failed": last_failed or "-",
    }


def wal_segments() -> list:
    wal_dir = os.path.join(DATA, "pg_wal")
    if not os.path.isdir(wal_dir):
        return []
    return sorted(n for n in os.listdir(wal_dir)
                  if len(n) == 24 and all(c in "0123456789ABCDEF" for c in n))


def main() -> int:
    print("=== prepare an isolated cluster ===")
    stop_cluster()
    if not os.path.isdir(os.path.join(DATA, "base")):
        sys.exit("drill cluster %s missing; run initdb first" % DATA)
    shutil.rmtree(GOOD_ARCHIVE, ignore_errors=True)
    os.makedirs(GOOD_ARCHIVE, exist_ok=True)
    start_cluster()
    if not wait_ready():
        sys.exit("drill cluster did not become ready")

    if scalar("SHOW archive_mode") != "on":
        sys.exit("archive_mode is off; this drill needs it on")

    print("=== 1. break the archive_command and write a segment ===")
    # A path that cannot exist makes `copy` fail deterministically on every platform.
    broken = "exit /b 1" if os.name == "nt" else "false"
    set_archive(broken)
    baseline = archiver_state()
    print("   baseline:", baseline)

    psql("CREATE TABLE IF NOT EXISTS arcfail_probe(id int primary key, padded text)")
    psql("INSERT INTO arcfail_probe VALUES (1, repeat('x', 2000)) "
         "ON CONFLICT (id) DO UPDATE SET padded = excluded.padded")
    psql("SELECT pg_switch_wal()")
    # Give the archiver a few cycles to fail and retry.
    for _ in range(20):
        time.sleep(1)
        state = archiver_state()
        if state["failed"] > baseline["failed"]:
            break
    broken_state = archiver_state()
    print("   after failing archive:", broken_state)

    if broken_state["failed"] <= baseline["failed"]:
        print("FAIL: a broken archive_command was NOT reported as a failure")
        return 1
    if broken_state["last_failed"] in ("-", ""):
        print("FAIL: the failed segment was not recorded in last_failed_wal, so the "
              "operator cannot tell WHICH segment is at risk")
        return 1
    print("   visible failure: last_failed_wal =", broken_state["last_failed"])

    print("=== 2. the segment must be RETAINED for retry, not dropped ===")
    segments = wal_segments()
    failed_segment = broken_state["last_failed"]
    if failed_segment not in segments:
        print("FAIL: the failed WAL segment %s was removed from pg_wal; PostgreSQL "
              "must retain it so the archive can catch up (PITR depends on it)"
              % failed_segment)
        return 1
    print("   retained in pg_wal:", failed_segment)

    print("=== 3. repair the command; the archiver must recover on its own ===")
    # `%p` is PostgreSQL's own placeholder; escape it for Python's % formatting.
    archive_dir = GOOD_ARCHIVE.replace("\\", "/")
    # PostgreSQL expands %p and %f; the final command string must contain exactly ONE
    # percent. Inside a Python %-format that means %%p / %%f in the source.
    if os.name == "nt":
        good = "cmd /c copy /Y \"%%p\" \"%s/%%f\"" % archive_dir
    else:
        good = 'cp "%%p" "%s/%%f"' % archive_dir
    print("   repair archive_command:", good)
    set_archive(good)
    recovered = None
    for _ in range(30):
        time.sleep(1)
        state = archiver_state()
        if state["archived"] > baseline["archived"] and failed_segment in os.listdir(GOOD_ARCHIVE):
            recovered = state
            break
    if recovered is None:
        print("FAIL: after repairing archive_command the archiver did not archive the "
              "retained segment: %s" % archiver_state())
        return 1
    print("   recovered:", recovered)

    archived_files = sorted(os.listdir(GOOD_ARCHIVE))
    if failed_segment not in archived_files:
        print("FAIL: the previously failed segment %s never reached the archive" % failed_segment)
        return 1

    print()
    print("  broken archive_command            : failure REPORTED (failed_count +1)")
    print("  failed segment identified         : %s" % failed_segment)
    print("  segment retained in pg_wal        : yes")
    print("  archiver self-recovered after fix : yes (segment archived)")
    print()
    print("WAL ARCHIVE-FAILURE VERDICT: PASS")
    stop_cluster()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as exc:
        print("DRILL ERROR: %s" % exc)
        sys.exit(2)