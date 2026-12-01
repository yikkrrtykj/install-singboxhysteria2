"""PostgreSQL read-only verification helpers for the UM-LT traffic lab.

The lab historically verified stored rows by opening the Center's SQLite file directly
(`open_sqlite_readonly`, `sqlite_schema_version`, `sqlite_table_columns`). That ties the
lab to the legacy engine: it cannot assert anything about a PostgreSQL Center, which is
now the only production runtime.

This module provides the same three capabilities against PostgreSQL, so the lab's
assertions can run against the production engine. It is deliberately READ-ONLY and uses
`psql` with the connection supplied through libpq environment variables — never on the
command line, because a DSN may embed a password and argv is world-readable on Linux.

Design notes
------------
* **No new Python dependency.** The lab already shells out to external binaries, and
  adding `psycopg` would change the lab's dependency set. `psql` is guaranteed present
  wherever a PostgreSQL Center is running.
* **Same shapes as the SQLite helpers** so call sites do not need rewriting:
      table_exists(psql, dsn, table) -> bool
      table_columns(psql, dsn, table) -> list[str]
      schema_version(psql, dsn) -> int
      fetch_rows(psql, dsn, query) -> list[dict]
* **Read-only by construction.** Every statement goes through a single read-only path;
  there is no generic execute().
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.parse


class PostgresLabError(RuntimeError):
    """Raised when a PostgreSQL verification read fails."""


def _dsn_env(dsn: str) -> dict:
    """Decompose a postgres:// URL into libpq PG* variables.

    The DSN never reaches argv: a password-bearing command line is visible to any local
    user via /proc/<pid>/cmdline on Linux.
    """
    parsed = urllib.parse.urlparse(dsn)
    if parsed.scheme not in ("postgres", "postgresql"):
        raise PostgresLabError("dsn must be a postgres:// URL")
    env = {}
    if parsed.hostname:
        env["PGHOST"] = parsed.hostname
    if parsed.port:
        env["PGPORT"] = str(parsed.port)
    if parsed.username:
        env["PGUSER"] = parsed.username
    if parsed.password:
        env["PGPASSWORD"] = parsed.password
    if parsed.path and parsed.path != "/":
        env["PGDATABASE"] = parsed.path.lstrip("/")
    query = urllib.parse.parse_qs(parsed.query)
    if "sslmode" in query:
        env["PGSSLMODE"] = query["sslmode"][0]
    else:
        env["PGSSLMODE"] = "prefer"
    return env


def _psql(psql: str, dsn: str, sql: str) -> str:
    """Run one read-only statement and return stdout."""
    env = dict(os.environ)
    env.update(_dsn_env(dsn))
    completed = subprocess.run(
        [psql, "-X", "-q", "-tAc", sql],
        env=env, capture_output=True, text=True, timeout=60)
    if completed.returncode != 0:
        raise PostgresLabError(
            "psql failed (%d): %s" % (completed.returncode, completed.stderr.strip()[:400]))
    return completed.stdout


def table_exists(psql: str, dsn: str, table: str) -> bool:
    """True when `table` exists in the Center's current schema."""
    out = _psql(psql, dsn,
                "SELECT EXISTS (SELECT 1 FROM information_schema.tables "
                "WHERE table_schema = current_schema() AND table_name = %s)"
                % _literal(table))
    return out.strip() == "t"


def table_columns(psql: str, dsn: str, table: str) -> list:
    """Column names of `table` in ordinal order."""
    out = _psql(psql, dsn,
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = %s "
                "ORDER BY ordinal_position" % _literal(table))
    return [line for line in out.splitlines() if line.strip()]


def schema_version(psql: str, dsn: str) -> int:
    """The applied PostgreSQL Center schema version (0 when the table is absent)."""
    if not table_exists(psql, dsn, "pg_schema_migrations"):
        return 0
    out = _psql(psql, dsn,
                "SELECT COALESCE(MAX(version), 0) FROM pg_schema_migrations")
    try:
        return int(out.strip() or "0")
    except ValueError:
        return 0


def fetch_rows(psql: str, dsn: str, query: str) -> list:
    """Run a SELECT and return rows as dicts (json_agg keeps types stable)."""
    wrapped = "SELECT COALESCE(json_agg(t), '[]'::json) FROM (%s) t" % query
    out = _psql(psql, dsn, wrapped)
    try:
        return json.loads(out or "[]")
    except json.JSONDecodeError as exc:
        raise PostgresLabError("could not decode JSON rows: %s" % exc) from exc


def _literal(value: str) -> str:
    """Quote a string literal for a read-only catalog predicate."""
    return "'" + value.replace("'", "''") + "'"


def traffic_reports(psql: str, dsn: str, limit: int = 200) -> list:
    """The rev-7 normalized report rows, newest first."""
    return fetch_rows(psql, dsn,
                       "SELECT * FROM traffic_observation_reports "
                       "ORDER BY report_row_id DESC LIMIT %d" % int(limit))


def traffic_observations(psql: str, dsn: str, limit: int = 500) -> list:
    """The rev-7 normalized per-inbound observations, with their report context.

    This MUST mirror the SQLite helper exactly: it LEFT JOINs the report row and
    aliases `source_epoch`, `report_sequence`, `report_availability` and
    `report_freshness`. The lab's `traffic_series()` aggregates on
    `(source_epoch, inbound_tag)`, so a bare `SELECT *` silently yields no series and
    trips the "center store normalized a ... series" assertion.
    """
    return fetch_rows(psql, dsn, (
        "SELECT o.*, r.source_epoch AS source_epoch, "
        "r.sequence AS report_sequence, "
        "r.availability AS report_availability, "
        "r.freshness AS report_freshness "
        "FROM traffic_observations o "
        "LEFT JOIN traffic_observation_reports r "
        "ON r.report_row_id = o.report_row_id "
        "ORDER BY o.id LIMIT %d") % int(limit))


def traffic_series(observations: list) -> dict:
    """Aggregate observations into (source_epoch, inbound) series.

    Deliberately a port of `um_lt_lab_lib.traffic_series` so the PostgreSQL path
    aggregates identically to the SQLite path.
    """
    series = {}
    for row in observations:
        epoch = row.get("source_epoch")
        tag = row.get("inbound_tag")
        if not epoch or not tag:
            continue
        key = (epoch, tag)
        entry = series.setdefault(key, {
            "source_epoch": epoch,
            "inbound_tag": tag,
            "kind": row.get("kind"),
            "uplink": 0,
            "downlink": 0,
            "rows": 0,
        })
        entry["uplink"] += int(row.get("uplink_observed_lower_bound_bytes") or 0)
        entry["downlink"] += int(row.get("downlink_observed_lower_bound_bytes") or 0)
        entry["rows"] += 1
    return series