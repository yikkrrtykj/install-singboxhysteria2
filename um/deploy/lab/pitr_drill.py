"""UM-E WAL / PITR drill — base backup + point-in-time recovery, end to end.

WHY THIS EXISTS
---------------
E3 was recorded as NOT-RUN on the belief that this bundled PostgreSQL build ships no
`pg_basebackup`, so physical backup and WAL replay "cannot be drilled". That belief was
WRONG. The low-level primitives `pg_backup_start` / `pg_backup_stop` / `pg_switch_wal`
are present, and continuous archiving works with `archive_mode=on`. A base backup is just
"start backup -> copy the data directory -> stop backup", which is what `pg_basebackup`
does internally.

DESIGN (and the traps that were hit while getting it right)
----------------------------------------------------------
* `pg_backup_start`/`pg_backup_stop` are SESSION-scoped: calling them from two separate
  psql invocations fails with "backup is not in progress". They must run in ONE session.
* `pg_backup_start(..., exclusive=false)` returns the backup label from `pg_backup_stop`
  instead of writing `pg_wal/backup_label` (which a directory copy that excludes pg_wal
  would lose). This script writes the returned label into the copy as PLAIN text.
* On Windows, `restore_command` runs through cmd.exe already; prefixing it with
  `cmd /c` silently fails. With the archived WAL placed directly in `pg_wal`, a
  deliberately-failing `restore_command` tells PostgreSQL "no more archived WAL".
* `recovery.signal` mode REQUIRES a `restore_command` key even when the WAL is local.

SEQUENCE (the order matters; writing the "after" rows before the backup makes the test
meaningless)
----------------------------------------------------------------------------------------
  1. take the base backup (rows that exist NOW are inside it)
  2. insert row BEFORE the target, record the current WAL LSN
  3. insert row AFTER the target
  4. archive WAL, then destroy the cluster uncleanly
  5. restore the backup, replay archived WAL, stop at the recorded LSN
  6. assert: rows from (1) and (2) are present, rows from (3) are ABSENT

That last assertion is what "point in time" actually means.

Run:  python um/deploy/lab/pitr_drill.py
Exit: 0 on PASS, 1 on FAIL, 2 when the environment cannot run it.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time

SRC_PORT = 55440
DST_PORT = 55441
TMP = os.environ.get("TEMP") or "/tmp"
BIN = os.path.join(TMP, "pg17", "pgsql", "bin")
SRC = os.path.join(TMP, "pgdata-pitr")
ARC = os.path.join(TMP, "pgwal-archive")
BAK = os.path.join(TMP, "pgbase-pitr")
DST = os.path.join(TMP, "pgdata-pitr-restore")


def exe(name: str) -> str:
    candidate = os.path.join(BIN, name + (".exe" if os.name == "nt" else ""))
    if os.path.exists(candidate):
        return candidate
    found = shutil.which(name)
    if found:
        return found
    sys.exit("cannot find %s; set up the PostgreSQL bin directory" % name)


def run(args, check=True, timeout=180):
    completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and completed.returncode != 0:
        raise RuntimeError("%s failed (%d): %s %s"
                           % (args[0], completed.returncode,
                              completed.stdout[-400:], completed.stderr[-400:]))
    return completed


def psql(port, sql, db="postgres"):
    completed = run([exe("psql"), "-h", "127.0.0.1", "-p", str(port), "-U", "postgres",
                     "-d", db, "-q", "-t", "-A", "-X", "-c", sql])
    lines = [ln for ln in completed.stdout.splitlines()
             if ln.strip() and "NOTICE" not in ln and "WARNING" not in ln]
    return "\n".join(lines).strip()


def wait_ready(port, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        completed = run([exe("pg_isready"), "-h", "127.0.0.1", "-p", str(port)], check=False)
        if completed.returncode == 0:
            return True
        time.sleep(1)
    return False


def start_postgres(datadir, port, logname):
    out = open(os.path.join(datadir, logname + ".out"), "wb")
    err = open(os.path.join(datadir, logname + ".err"), "wb")
    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    proc = subprocess.Popen(
        [exe("postgres"), "-D", datadir, "-p", str(port),
         "-c", "listen_addresses=127.0.0.1"],
        stdout=out, stderr=err, creationflags=flags)
    return proc


def stop_cluster(datadir, mode="fast"):
    run([exe("pg_ctl"), "-D", datadir, "-m", mode, "stop"], check=False, timeout=120)
    time.sleep(2)


def stop_all_drill_processes():
    """Stop anything still holding the drill data directories."""
    for datadir in (SRC, DST):
        run([exe("pg_ctl"), "-D", datadir, "-m", "immediate", "stop"], check=False, timeout=120)
    time.sleep(2)


def configure_archiving():
    conf = os.path.join(SRC, "postgresql.conf")
    with open(conf, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    kept = [ln for ln in text.splitlines()
            if not ln.startswith("archive_mode") and not ln.startswith("archive_command")]
    fwd = ARC.replace("\\", "/")
    kept.append("archive_mode = on")
    # Windows: forward slashes avoid PostgreSQL's single-quote backslash parsing.
    kept.append("archive_command = 'cmd /c copy /Y \"%%p\" \"%s/%%f\"'" % fwd)
    with open(conf, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(kept) + "\n")


def assert_port_free(port, label):
    """Fail if something is ALREADY listening.

    The drill uses fixed ports, and the recovered-cluster assertions are satisfied by
    any cluster holding the expected rows. A stale listener from an earlier run would
    therefore be queried as "the restored cluster" and could produce a false PASS.
    """
    if wait_ready(port, seconds=2):
        raise RuntimeError(
            "%s port %d is already in use by another PostgreSQL instance; stop it first "
            "(a stale listener would make this drill assert against the wrong cluster)"
            % (label, port))


def main():
    print("=== prepare isolated cluster ===")
    stop_all_drill_processes()
    assert_port_free(SRC_PORT, "source")
    assert_port_free(DST_PORT, "recovered")
    if not os.path.isdir(os.path.join(SRC, "base")):
        sys.exit("drill cluster %s missing; run initdb first" % SRC)
    for path in (ARC, BAK, DST):
        shutil.rmtree(path, ignore_errors=True)
    os.makedirs(ARC, exist_ok=True)
    configure_archiving()

    print("=== 1. start cluster and take the BASE BACKUP ===")
    start_postgres(SRC, SRC_PORT, "srv")
    if not wait_ready(SRC_PORT):
        sys.exit("source cluster did not become ready")
    psql(SRC_PORT, "DROP TABLE IF EXISTS pitr_probe")
    psql(SRC_PORT, "CREATE TABLE pitr_probe(id int primary key, label text not null)")
    psql(SRC_PORT, "INSERT INTO pitr_probe VALUES (1,'in-backup-1'),(2,'in-backup-2')")

    os.makedirs(BAK, exist_ok=True)
    script = os.path.join(TMP, "pitr_backup.sql")
    label_out = os.path.join(BAK, "backup_label")
    with open(script, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("SELECT pg_backup_start('um-e-pitr', false);\n")
        # Copy the data directory between start and stop; pg_wal is excluded (its
        # contents are rebuilt from the archive during recovery).
        handle.write("\\! robocopy \"%s\" \"%s\" /E /NFL /NDL /NJH /NJS /NP /XD pg_wal "
                     "/XF postmaster.pid postmaster.opts\n"
                     % (SRC.replace("\\", "/"), BAK.replace("\\", "/")))
        # The label comes back as the stop() result; write it as PLAIN text (not CSV).
        handle.write("\\o %s\n" % label_out.replace("\\", "/"))
        handle.write("SELECT pg_backup_stop(true);\n")
        handle.write("\\o\n")
    run([exe("psql"), "-h", "127.0.0.1", "-p", str(SRC_PORT), "-U", "postgres",
         "-d", "postgres", "-q", "-t", "-A", "-X", "-f", script], timeout=300)

    # The captured label comes back as a CSV field, e.g.
    #   (0/14000028,"START WAL LOCATION: 0/14000028 (file 000000010000000000000014)
    #    CHECKPOINT LOCATION: ...
    #    ","")
    # Extract the QUOTED BLOCK with a regex instead of splitting on quotes: splitting
    # destroys the ")" that belongs to "(file ...)", which PostgreSQL then rejects with
    # "invalid data in file backup_label".
    raw = open(label_out, encoding="utf-8", errors="replace").read()
    match = re.search('"([^"]*)"', raw, re.S)
    if not match:
        match = re.search(r'"(.*)"', raw, re.S)
    if not match:
        sys.exit("could not extract the label text from: %r" % raw[:200])
    block = match.group(1).replace('""', '"')
    fields = {}
    for line in block.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key and value:
            fields[key] = value
    order = ["START WAL LOCATION", "CHECKPOINT LOCATION", "BACKUP METHOD",
             "BACKUP FROM", "START TIME", "LABEL", "START TIMELINE"]
    missing = [k for k in order if k not in fields]
    if missing:
        sys.exit("backup label incomplete: missing %s (got %s)" % (missing, sorted(fields)))
    with open(label_out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("".join("%s: %s\n" % (k, fields[k]) for k in order))
    print("   backup label:", fields["START WAL LOCATION"])
    psql(SRC_PORT, "SELECT pg_switch_wal()")

    print("=== 2. insert the row BEFORE the recovery target, record the LSN ===")
    psql(SRC_PORT, "INSERT INTO pitr_probe VALUES (3,'BEFORE-TARGET-3')")
    target_lsn = psql(SRC_PORT, "SELECT pg_current_wal_lsn()")
    print("   recovery target LSN =", target_lsn)
    time.sleep(1)

    print("=== 3. insert the row AFTER the target ===")
    psql(SRC_PORT, "INSERT INTO pitr_probe VALUES (4,'AFTER-TARGET-4')")
    psql(SRC_PORT, "SELECT pg_switch_wal()")
    time.sleep(6)

    archived = [n for n in os.listdir(ARC) if len(n) >= 24]
    print("   archived WAL segments:", len(archived))
    if not archived:
        sys.exit("archiving produced no WAL segments")

    print("=== 4. DESTROY the cluster uncleanly (simulated loss) ===")
    stop_cluster(SRC, "immediate")
    if wait_ready(SRC_PORT, seconds=5):
        sys.exit("the source cluster survived the simulated loss")
    print("   source cluster is gone")

    print("=== 5. RESTORE the base backup and replay WAL to the target LSN ===")
    shutil.copytree(BAK, DST)
    os.makedirs(os.path.join(DST, "pg_wal", "archive_status"), exist_ok=True)
    for name in archived:
        source = os.path.join(ARC, name)
        if os.path.isfile(source):
            shutil.copy2(source, os.path.join(DST, "pg_wal", name))
    with open(os.path.join(DST, "postgresql.auto.conf"), "w",
              encoding="utf-8", newline="\n") as handle:
        # A restore_command that always fails = "no further archived WAL"; the segments
        # are already local, and the key itself is mandatory in recovery.signal mode.
        handle.write("restore_command = 'exit /b 1'\n")
        handle.write("recovery_target_lsn = '%s'\n" % target_lsn)
        handle.write("recovery_target_action = 'promote'\n")
    open(os.path.join(DST, "recovery.signal"), "w").close()

    start_postgres(DST, DST_PORT, "rec")
    if not wait_ready(DST_PORT, seconds=120):
        log = open(os.path.join(DST, "rec.err"), encoding="utf-8", errors="replace").read()
        print(log[-2000:])
        sys.exit("recovery cluster did not become ready")
    time.sleep(3)

    print("=== 6. ASSERT the recovered point-in-time state ===")
    rows = psql(DST_PORT, "SELECT id||'='||label FROM pitr_probe ORDER BY id")
    in_recovery = psql(DST_PORT, "SELECT pg_is_in_recovery()")
    print("   recovered rows:", rows.replace("\n", ", "))
    print("   pg_is_in_recovery =", in_recovery)

    ids = {line.split("=")[0].strip() for line in rows.splitlines() if "=" in line}
    ok_backup = {"1", "2"} <= ids
    ok_before = "3" in ids
    ok_after = "4" not in ids
    ok_promote = in_recovery == "f"

    print()
    print("  rows inside the base backup            : %s" % ("present" if ok_backup else "MISSING"))
    print("  row written BEFORE the target           : %s" % ("present" if ok_before else "MISSING"))
    print("  row written AFTER the target            : %s"
          % ("absent (correct)" if ok_after else "WRONGLY PRESENT"))
    print("  cluster promoted (read-write)           : %s" % ("yes" if ok_promote else "NO"))

    verdict = "PASS" if (ok_backup and ok_before and ok_after and ok_promote) else "FAIL"
    print()
    print("PITR VERDICT: %s" % verdict)

    stop_cluster(DST, "fast")
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as exc:
        print("DRILL ERROR: %s" % exc)
        sys.exit(2)