#!/usr/bin/env python3
"""Derive the PostgreSQL schema from the real SQLite v17 schema dump.

Input: a schema dump produced by `go run ./cmd/um-pg-schema-dump` (sqlite_master
DDL of a fully migrated SQLite center). Output: schema_postgres.sql, embedded by
the store package and applied by the PostgreSQL migration runner.

This generator is deliberately deterministic and checked in: changing the SQLite
schema requires re-running it and reviewing the generated PostgreSQL delta.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

PG_MIGRATIONS = """
CREATE TABLE IF NOT EXISTS pg_schema_migrations (
    version     BIGINT PRIMARY KEY,
    applied_at  BIGINT NOT NULL,
    description TEXT NOT NULL
);
"""

SEEDS = """
INSERT INTO retention_state(id, degraded, failure_count, last_run_at, last_error)
VALUES (1, 0, 0, NULL, NULL) ON CONFLICT (id) DO NOTHING;

INSERT INTO capacity_state(id, version)
VALUES (1, 0) ON CONFLICT (id) DO NOTHING;
"""

IMMUTABLE_FN = """
CREATE OR REPLACE FUNCTION route_mapping_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND EXISTS (
        SELECT 1 FROM purge_ops p
        WHERE p.event_id = OLD.event_id AND p.state IN ('mapping', 'finalizing')
    ) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% rows are immutable', TG_TABLE_NAME;
END;
$$;
"""

IMMUTABLE_TRIGGERS = """
CREATE OR REPLACE TRIGGER route_mapping_versions_immutable
    BEFORE UPDATE OR DELETE ON route_mapping_versions
    FOR EACH ROW EXECUTE FUNCTION route_mapping_immutable();

CREATE OR REPLACE TRIGGER route_mapping_entries_immutable
    BEFORE UPDATE OR DELETE ON route_mapping_entries
    FOR EACH ROW EXECUTE FUNCTION route_mapping_immutable();
"""


def strip_check_containing(sql: str, needle: str) -> str:
    """Remove a CHECK (...) clause whose body contains needle (balanced parens)."""
    out = []
    i = 0
    while True:
        idx = sql.find("CHECK", i)
        if idx < 0:
            out.append(sql[i:])
            break
        # Find the '(' after CHECK.
        p = sql.find("(", idx)
        if p < 0:
            out.append(sql[i:])
            break
        depth = 0
        end = -1
        for j in range(p, len(sql)):
            c = sql[j]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    end = j + 1
                    break
        if end < 0:
            out.append(sql[i:])
            break
        clause = sql[idx:end]
        if needle in clause:
            out.append(sql[i:idx])
            i = end
        else:
            out.append(sql[i:end])
            i = end
    return "".join(out)


def convert_table(name: str, sql: str) -> str:
    body = sql
    body = body.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY")
    # SQLite typeof() checks only assert the storage class; PostgreSQL column
    # types already enforce it, so drop the whole CHECK clause.
    body = strip_check_containing(body, "typeof(")
    # Remove the SQLite STRICT table keyword.
    body = re.sub(r"\)\s*STRICT\s*$", ")", body)
    # Type mapping (word boundaries only; identifiers never contain these words
    # as standalone tokens in the dumped DDL).
    body = re.sub(r"\bINTEGER\b", "BIGINT", body)
    body = re.sub(r"\bREAL\b", "DOUBLE PRECISION", body)
    body = re.sub(r"\bBLOB\b", "BYTEA", body)
    # SQLite's COLLATE NOCASE has no PostgreSQL equivalent in a plain column
    # definition. Usernames must stay case-insensitively unique, so the inline
    # UNIQUE is replaced by a functional unique index on lower(username) below.
    if "COLLATE NOCASE" in body:
        body = body.replace("COLLATE NOCASE", "").replace(" NOT NULL UNIQUE", " NOT NULL")
    return body


def split_objects(dump: str):
    parts = re.split(r"\n-- (table|index|view|trigger) ([A-Za-z0-9_]+)\n", dump)
    # parts[0] is preamble; then triples of (type, name, sql)
    objs = []
    for i in range(1, len(parts), 3):
        typ, name, sql = parts[i], parts[i + 1], parts[i + 2]
        sql = sql.strip()
        if sql.endswith(";"):
            sql = sql[:-1]
        objs.append((typ, name, sql))
    return objs


def topo_order(tables: list[tuple[str, str]]) -> list[tuple[str, str]]:
    deps = {}
    names = {n for n, _ in tables}
    for name, sql in tables:
        deps[name] = set(re.findall(r"REFERENCES\s+([A-Za-z0-9_]+)", sql)) & names
    ordered, seen = [], set()

    def visit(n: str, stack: set[str]):
        if n in seen:
            return
        if n in stack:
            raise SystemExit(f"cyclic FK dependency at {n}")
        stack.add(n)
        for d in sorted(deps[n]):
            visit(d, stack)
        stack.remove(n)
        seen.add(n)
        sql = next(s for name, s in tables if name == n)
        ordered.append((n, sql))

    for name, _ in tables:
        visit(name, set())
    return ordered


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: gen.py <sqlite-schema-dump.sql> <output-dir>")
    src = Path(sys.argv[1]).read_text(encoding="utf-8")
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    objs = split_objects(src)
    tables = [(n, convert_table(n, s)) for t, n, s in objs if t == "table" and n != "schema_migrations"]
    indexes = [(n, s) for t, n, s in objs if t == "index"]
    views = [(n, s) for t, n, s in objs if t == "view"]
    triggers = [(n, s) for t, n, s in objs if t == "trigger"]

    out: list[str] = [
        "-- PostgreSQL 17 schema for the UM Center.",
        "-- GENERATED by um/tools/pgschema/gen.py from the SQLite v17 schema dump.",
        "-- Do not edit by hand: regenerate and review the delta.",
        "",
        PG_MIGRATIONS,
    ]
    for name, sql in topo_order(tables):
        out.append(f"\n-- table {name}\n{sql};")
    for name, sql in indexes:
        out.append(f"\n-- index {name}\n{sql};")
    # Case-insensitive username uniqueness (SQLite COLLATE NOCASE equivalent).
    out.append(
        "\n-- index umc_users_username_lower_key (case-insensitive uniqueness)\n"
        'CREATE UNIQUE INDEX IF NOT EXISTS umc_users_username_lower_key'
        ' ON umc_users (lower(username));'
    )
    for name, sql in views:
        body = sql.replace("\n\t\t\t\tNULL, b.observed_at", "\n\t\t\t\tNULL::BIGINT, b.observed_at")
        out.append(f"\n-- view {name}\n{body};")
    out.append(IMMUTABLE_FN)
    out.append(IMMUTABLE_TRIGGERS)
    out.append(SEEDS)
    # The generator intentionally ignores the SQLite triggers: their exact
    # behaviour is reproduced by route_mapping_immutable() above.
    _ = triggers
    (outdir / "schema_postgres.sql").write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {outdir / 'schema_postgres.sql'} ({len(tables)} tables, {len(indexes)} indexes, {len(views)} views)")


if __name__ == "__main__":
    main()
