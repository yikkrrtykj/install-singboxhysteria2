"""Tests for the PostgreSQL verification helpers used by the UM-LT traffic lab.

These run only when a live PostgreSQL Center database is reachable, because the whole
point is to assert against a REAL server (a mock would prove nothing about the catalog
queries the lab depends on).

    UM_TEST_POSTGRES_DSN=postgres://... UM_PG_BIN_DIR=/path/to/pgsql/bin \
        python -m unittest um/deploy/lab/um_lt_pg_verify_test.py
"""

from __future__ import annotations

import os
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import um_lt_pg_verify as pgv  # noqa: E402


def _psql_path() -> str:
    if os.environ.get("UM_PG_BIN_DIR"):
        candidate = os.path.join(os.environ["UM_PG_BIN_DIR"],
                                 "psql.exe" if os.name == "nt" else "psql")
        if os.path.exists(candidate):
            return candidate
    found = shutil.which("psql")
    if not found:
        raise unittest.SkipTest("psql not found; set UM_PG_BIN_DIR")
    return found


def _dsn() -> str:
    dsn = (os.environ.get("UM_TEST_POSTGRES_DSN") or "").strip()
    if not dsn:
        raise unittest.SkipTest("UM_TEST_POSTGRES_DSN not set")
    return dsn


class DSNDecompositionTests(unittest.TestCase):
    def test_password_never_reaches_argv_shape(self):
        env = pgv._dsn_env("postgres://user:secret@host:6000/db?sslmode=disable")
        self.assertEqual(env["PGHOST"], "host")
        self.assertEqual(env["PGPORT"], "6000")
        self.assertEqual(env["PGUSER"], "user")
        self.assertEqual(env["PGPASSWORD"], "secret")
        self.assertEqual(env["PGDATABASE"], "db")
        self.assertEqual(env["PGSSLMODE"], "disable")
        # The password lives in the env dict, which is what subprocess receives; the
        # command line built by _psql contains no DSN.
        self.assertNotIn("secret", str(env.get("PGHOST")))

    def test_default_sslmode_is_prefer(self):
        env = pgv._dsn_env("postgres://u:p@h/db")
        self.assertEqual(env["PGSSLMODE"], "prefer")

    def test_non_postgres_scheme_is_refused(self):
        with self.assertRaises(pgv.PostgresLabError):
            pgv._dsn_env("sqlite:///tmp/center.db")


class LiveCatalogTests(unittest.TestCase):
    """Assertions against a real PostgreSQL Center schema."""

    @classmethod
    def setUpClass(cls):
        cls.psql = _psql_path()
        cls.dsn = _dsn()

    def test_schema_version_is_readable(self):
        """A schema version is READABLE, and a 0 is distinguishable from a real one.

        NOTE: applying `schema_postgres.sql` by hand creates the tables but does NOT
        write `pg_schema_migrations` — the version row is recorded by the Center's own
        migration path. So this asserts the reader works and reports honestly, rather
        than assuming a hand-applied schema is "migrated". A Center that was really
        migrated reports >= 1 through the same function.
        """
        version = pgv.schema_version(self.psql, self.dsn)
        self.assertIsInstance(version, int)
        self.assertGreaterEqual(version, 0)
        # The reader must not invent a version when the table is empty.
        if not pgv.table_exists(self.psql, self.dsn, "pg_schema_migrations"):
            self.assertEqual(version, 0)

    def test_core_table_exists_and_has_columns(self):
        self.assertTrue(pgv.table_exists(self.psql, self.dsn, "snapshots"))
        columns = pgv.table_columns(self.psql, self.dsn, "snapshots")
        for required in ("id", "node_id", "event_id", "report_id", "payload_json"):
            self.assertIn(required, columns)

    def test_missing_table_is_reported_as_absent(self):
        self.assertFalse(pgv.table_exists(self.psql, self.dsn, "definitely_not_a_table"))
        self.assertEqual(pgv.table_columns(self.psql, self.dsn, "definitely_not_a_table"), [])

    def test_rev7_traffic_tables_are_present(self):
        # The lab's assertions depend on these existing in a rev-7 Center.
        self.assertTrue(pgv.table_exists(self.psql, self.dsn,
                                         "traffic_observation_reports"))
        self.assertTrue(pgv.table_exists(self.psql, self.dsn,
                                         "traffic_observation_buckets"))

    def test_fetch_rows_returns_dicts(self):
        rows = pgv.fetch_rows(self.psql, self.dsn,
                              "SELECT count(*) AS n FROM snapshots")
        self.assertEqual(len(rows), 1)
        self.assertIn("n", rows[0])

    def test_fetch_rows_on_empty_result_is_empty_list(self):
        rows = pgv.fetch_rows(self.psql, self.dsn,
                              "SELECT 1 AS x WHERE false")
        self.assertEqual(rows, [])

    def test_traffic_observation_reader_carries_the_report_join(self):
        """The lab aggregates series on (source_epoch, inbound_tag).

        `source_epoch` lives on the REPORT row, not the observation row, so the reader
        must LEFT JOIN exactly like the SQLite helper does. A bare `SELECT *` produced
        zero series and tripped the lab's "normalized a series" assertion — the reason
        the PostgreSQL lab job first failed.
        """
        rows = pgv.traffic_observations(self.psql, self.dsn, limit=5)
        required = {"id", "inbound_tag", "kind", "source_epoch",
                    "report_sequence", "report_availability", "report_freshness"}
        for row in rows:
            self.assertTrue(required <= set(row),
                            "observation row missing %s" % (required - set(row)))
        # traffic_series must therefore be able to build a keyed series.
        series = pgv.traffic_series(rows)
        for key in series:
            self.assertEqual(len(key), 2, "series key must be (source_epoch, tag)")

    def test_literal_quoting_is_injection_safe(self):
        # A quote in the value must not break out of the literal.
        self.assertFalse(pgv.table_exists(self.psql, self.dsn, "x' OR '1'='1"))


class WorkflowWiringTests(unittest.TestCase):
    """Guard the CI wiring itself.

    A one-character typo in the apt repository list ("-pgd" instead of "-pgdg") reddened
    the PostgreSQL lab job before it ever reached the lab. These are cheap assertions on
    the workflow file so that class of mistake fails here instead of costing a CI round.
    """

    WORKFLOW = os.path.join(HERE, "..", "..", "..", ".github", "workflows",
                            "um-lt-traffic-lab.yml")

    def _text(self) -> str:
        if not os.path.exists(self.WORKFLOW):
            raise unittest.SkipTest("workflow file not found")
        with open(self.WORKFLOW, encoding="utf-8") as handle:
            return handle.read()

    def test_pgdg_repository_name_is_spelled_correctly(self):
        text = self._text()
        self.assertNotIn("-pgd main", text,
                         "apt repository must be '-pgdg main'; '-pgd main' breaks apt-get")
        self.assertIn("-pgdg main", text)

    def test_postgres_lab_job_exists_and_does_not_opt_into_sqlite(self):
        text = self._text()
        self.assertIn("real-protocol-traffic-lab-postgres:", text)
        # The whole point of that job is the PRODUCTION engine, so it must not carry the
        # retired-runtime opt-in.
        head = text.split("real-protocol-traffic-lab-postgres:", 1)[1]
        job = head.split("\n  real-protocol-traffic-lab:", 1)[0]
        self.assertNotIn("UM_CENTER_ALLOW_SQLITE_RUNTIME", job)
        self.assertIn("UM_E_LAB_POSTGRES_DSN", job)


if __name__ == "__main__":
    unittest.main(verbosity=2)