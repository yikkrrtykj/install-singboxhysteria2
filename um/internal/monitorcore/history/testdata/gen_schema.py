#!/usr/bin/env python3
"""Extract the history schema from the Python runtime.

The Go port must create a database that is INDISTINGUISHABLE from the one the
Python monitor creates -- same tables, same indexes, same CHECK constraints, same
sqlite_master text -- because an existing production database has to be readable
by the new runtime and a database written by the new runtime has to remain
readable by the old one during rollback.

Retyping 400 lines of DDL would guarantee a drift, so the DDL is EXTRACTED by
running the oracle's own schema builders against an in-memory database and
dumping what SQLite recorded. The extraction is grouped by the builder that
created it, because the migrations apply different subsets:

    fresh      meta + v1 + journal + journal state + probe + incident
               + incident state + marker
    v1 -> v5   journal + journal state + probe + incident + incident state
               + marker + version flip
    v2 -> v5   probe + incident + incident state + marker + version flip
    v3 -> v5   incident + incident state + marker + version flip
    v4 -> v5   marker + version flip

The two state rows and the three meta rows are plain INSERTs; they are written
in Go and covered by the fresh-database differential.

Usage: python3 gen_schema.py > schema.json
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

GROUPS = [
    ("meta", lambda conn: conn.execute(META_DDL)),
    ("v1", lambda conn: ih.IncidentHistory._create_v1_tables(conn)),
    ("journal", lambda conn: ih.IncidentHistory._create_journal_tables(conn)),
    ("probe", lambda conn: ih.IncidentHistory._create_probe_table(conn)),
    ("incident", lambda conn: ih.IncidentHistory._create_incident_tables(conn)),
    ("marker", lambda conn: ih.IncidentHistory._create_marker_table(conn)),
]


def snapshot(conn):
    return {
        row[0]: (row[1], row[2])
        for row in conn.execute(
            "SELECT name, type, sql FROM sqlite_master WHERE sql IS NOT NULL")
    }


def main():
    conn = sqlite3.connect(":memory:")
    groups = []
    for name, build in GROUPS:
        before = snapshot(conn)
        build(conn)
        after = snapshot(conn)
        created = []
        for key in after:
            if key in before:
                continue
            kind, sql = after[key]
            created.append({"name": key, "type": kind, "sql": sql})
        groups.append({"name": name, "statements": created})
        if not created:
            raise SystemExit("group %r created nothing" % name)

    document = {
        "schema_version": ih.SCHEMA_VERSION,
        "db_name": ih.DB_NAME,
        "groups": groups,
        "shapes": {
            "1": sorted(ih._ALLOWED_V1_SHAPE),
            "2": sorted(ih._ALLOWED_V2_SHAPE),
            "3": sorted(ih._ALLOWED_V3_SHAPE),
            "4": sorted(ih._ALLOWED_V4_SHAPE),
            "5": sorted(ih._ALLOWED_V5_SHAPE),
        },
        "retention": {
            "seconds": ih.RETENTION_SECONDS,
            "target_bytes": ih.RETENTION_TARGET_BYTES,
            "ceiling_bytes": ih.RETENTION_CEILING_BYTES,
            "cleanup_interval_seconds": ih.CLEANUP_INTERVAL_SECONDS,
            "prune_batch_rows": ih.PRUNE_BATCH_ROWS,
            "prune_sources": [[table, column] for table, column in ih._PRUNE_SOURCES],
        },
        "query": {
            "limit_default": ih.QUERY_LIMIT_DEFAULT,
            "limit_max": ih.QUERY_LIMIT_MAX,
        },
        "busy_timeout_ms": ih.BUSY_TIMEOUT_MS,
    }
    sys.stdout.write(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
