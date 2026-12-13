#!/usr/bin/env python3
"""Build and inspect history databases at a chosen schema version.

Two directions have to hold, and this script is the other half of both:

  make <dir> <version>   build a database at an EXACT historical shape, using the
                         oracle's own schema builders, so the Go migration is
                         tested against the real v1/v2/v3/v4 files a production
                         monitor would have left behind
  inspect <dir>          open a database with the real IncidentHistory and report
                         what the PYTHON runtime thinks of it -- the rollback
                         direction: a database written by the Go runtime must
                         still be adoptable by the old one
  dump <dir>             print every schema object as SQLite recorded it, so two
                         runtimes can be compared object by object

Nothing here is imported by the product.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
MONITOR = os.path.join(REPO, "monitor-v2")
if MONITOR not in sys.path:
    sys.path.insert(0, MONITOR)

from web import incident_history as ih  # noqa: E402

META_DDL = ("CREATE TABLE meta ("
            " key TEXT NOT NULL PRIMARY KEY,"
            " value TEXT NOT NULL)")

GROUPS_FOR_VERSION = {
    1: ["v1"],
    2: ["v1", "journal"],
    3: ["v1", "journal", "probe"],
    4: ["v1", "journal", "probe", "incident"],
    5: ["v1", "journal", "probe", "incident", "marker"],
}


def build_group(conn, name):
    if name == "v1":
        ih.IncidentHistory._create_v1_tables(conn)
    elif name == "journal":
        ih.IncidentHistory._create_journal_tables(conn)
    elif name == "probe":
        ih.IncidentHistory._create_probe_table(conn)
    elif name == "incident":
        ih.IncidentHistory._create_incident_tables(conn)
    elif name == "marker":
        ih.IncidentHistory._create_marker_table(conn)
    else:
        raise SystemExit("unknown group %r" % name)


def make(directory, version, now=1757000000.0):
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, ih.DB_NAME)
    if os.path.exists(path):
        os.unlink(path)
    conn = sqlite3.connect(path)
    conn.execute(META_DDL)
    conn.executemany(
        "INSERT INTO meta (key, value) VALUES (?, ?)",
        [("schema_version", str(version)),
         ("created_at", ih._iso(now)),
         ("created_by_version", "python-fixture")])
    for name in GROUPS_FOR_VERSION[version]:
        build_group(conn, name)
        if name == "journal":
            ih.IncidentHistory._create_journal_state_row(conn, now)
        if name == "incident":
            ih.IncidentHistory._create_incident_state_row(conn, now)
    conn.commit()
    conn.close()
    return path


def dump(directory):
    path = os.path.join(directory, ih.DB_NAME)
    conn = sqlite3.connect(path)
    objects = [
        {"name": row[0], "type": row[1], "sql": row[2]}
        for row in conn.execute(
            "SELECT name, type, sql FROM sqlite_master"
            " WHERE sql IS NOT NULL ORDER BY name")
    ]
    version = conn.execute(
        "SELECT value FROM meta WHERE key='schema_version'").fetchone()
    conn.close()
    return {"schema_version": version[0] if version else None, "objects": objects}


def inspect(directory):
    history = ih.IncidentHistory(directory, run_id="python-inspect",
                                 monitor_version="python-inspect")
    history.open()
    health = history.health()
    version = None
    path = os.path.join(directory, ih.DB_NAME)
    if os.path.exists(path):
        conn = sqlite3.connect(path)
        row = conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'").fetchone()
        version = row[0] if row else None
        conn.close()
    history.close()
    return {"health": health, "schema_version": version}


def business_rows(directory, rollback=False):
    """Read every original column without creating a missing database."""
    from pathlib import Path
    path = Path(directory, ih.DB_NAME).resolve(strict=True)
    if rollback:
        history = ih.IncidentHistory(directory, run_id="rollback",
                                     clock=lambda: 1757000000.0)
        try:
            history.open()
            health = history.health()
            if not health["enabled"] or health["degraded"]:
                raise RuntimeError(health["last_error_code"])
        finally:
            history.close()
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise RuntimeError("history integrity check failed")
        version = conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'").fetchone()[0]
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name != 'meta'"
            " AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
        rows = {}
        for (name,) in tables:
            quoted = name.replace('"', '""')
            rows[name] = conn.execute(
                'SELECT * FROM "' + quoted + '" ORDER BY rowid').fetchall()
        return {"version": version, "rows": rows}
    finally:
        conn.close()


def main(argv):
    if len(argv) < 3:
        raise SystemExit(
            "usage: make_db.py {make|make-with-rows|dump|inspect|rows|rollback|bump} <dir> [version]")
    command, directory = argv[1], argv[2]
    if command == "make":
        version = int(argv[3]) if len(argv) > 3 else ih.SCHEMA_VERSION
        path = make(directory, version)
        sys.stdout.write(json.dumps({"path": path, "version": version}) + "\n")
        return 0
    if command == "make-with-rows":
        from seed_takeover import seed
        print(json.dumps(seed(directory, int(argv[3]))))
        return 0
    if command in ("rows", "rollback"):
        print(json.dumps(business_rows(directory, command == "rollback")))
        return 0
    if command == "bump":
        from seed_takeover import bump
        bump(directory, argv[3])
        return 0
    if command == "dump":
        sys.stdout.write(json.dumps(dump(directory), indent=2, sort_keys=True) + "\n")
        return 0
    if command == "inspect":
        sys.stdout.write(json.dumps(inspect(directory), indent=2, sort_keys=True) + "\n")
        return 0
    raise SystemExit("unknown command %r" % command)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
