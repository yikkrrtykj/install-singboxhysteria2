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

    def test_psql_spawned_argv_contains_no_credential(self):
        """Capture the REAL argv subprocess receives and assert the secret is absent.

        The earlier version of this file asserted a substring on PGHOST, which could not
        fail. Credentials must travel only in the child ENVIRONMENT; a password on argv
        is readable by any local user via /proc/<pid>/cmdline.
        """
        captured = {}

        class _Done:
            returncode = 0
            stdout = "t\n"
            stderr = ""

        def fake_run(args, **kwargs):
            captured["args"] = list(args)
            captured["env"] = kwargs.get("env") or {}
            return _Done()

        original = pgv.subprocess.run
        pgv.subprocess.run = fake_run
        try:
            pgv._psql("psql", "postgres://user:s3cr3t-pw@host:6000/db?sslmode=disable",
                      "SELECT 1")
        finally:
            pgv.subprocess.run = original

        argv = " ".join(captured["args"])
        self.assertNotIn("s3cr3t-pw", argv, "the password leaked onto the command line")
        self.assertNotIn("postgres://", argv, "the DSN leaked onto the command line")
        self.assertEqual(captured["env"].get("PGPASSWORD"), "s3cr3t-pw",
                         "the password must be present in the child environment")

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
        # Assert the READER AGREES WITH THE TABLE, not that any particular number appears.
        # `schema_postgres.sql` creates `pg_schema_migrations` but writes no row (the
        # Centre's own migration path records the version), so "table exists" does not
        # imply "version present". Comparing against the catalog can fail for the right
        # reason; asserting an integer range cannot fail at all.
        if pgv.table_exists(self.psql, self.dsn, "pg_schema_migrations"):
            raw = pgv._psql(self.psql, self.dsn,
                            "SELECT COALESCE(MAX(version), 0) FROM pg_schema_migrations")
            self.assertEqual(version, int(raw.strip() or "0"),
                             "schema_version() disagrees with pg_schema_migrations")
        else:
            self.assertEqual(version, 0,
                             "no migrations table, but a version was reported")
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
        import um_lt_lab_lib as lab

        rows = pgv.traffic_observations(self.psql, self.dsn, limit=5)
        # The PostgreSQL module deliberately has no aggregation of its own; the lab's
        # single implementation must be able to consume these rows unchanged.
        self.assertFalse(hasattr(pgv, "traffic_series"),
                         "pgv must not reimplement traffic_series (the lab has the one true copy)")
        if not rows:
            self.skipTest("no traffic_observation rows in this database to shape-check")
        required = {"id", "inbound_tag", "kind", "source_epoch",
                    "report_sequence", "report_availability", "report_freshness",
                    "uplink_observed_lower_bound_bytes",
                    "downlink_observed_lower_bound_bytes",
                    "quality", "availability"}
        for row in rows:
            self.assertTrue(required <= set(row),
                            "observation row missing %s" % (required - set(row)))
        # The authoritative aggregator must produce a (source_epoch, tag) series, and it
        # must use per-epoch MAX (never a sum) as its docstring requires.
        series = lab.traffic_series(rows)
        self.assertTrue(series, "the lab aggregator built no series from non-empty rows")
        for key in series:
            self.assertIsInstance(key, tuple)
            self.assertEqual(len(key), 2, "series key must be (source_epoch, tag)")
        for slot in series.values():
            self.assertIn("max_uplink_lower_bound", slot)
            self.assertNotIn("uplink", slot,
                             "a summed total means a fabricated lifetime figure")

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