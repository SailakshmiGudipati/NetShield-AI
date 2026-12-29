"""OPT-IN real-PostgreSQL integration harness for the migration runner.

PREPARED in Step 2E-preflight; NOT YET EXECUTED against any database.
Every database-touching test class is skipped unless ALL of the following
hold in the environment of the test process:

    NETSHIELD_RUN_POSTGRES_TESTS=1
    NETSHIELD_TEST_DATABASE_NAME=netshield_migration_test

and the harness additionally refuses any target outside the fixed allowlist
{'netshield_migration_test', 'netshield_migration_test_base'} — in
particular it refuses the development database 'netshield'. There is no
fallback to settings defaults: in-process helpers build connections with an
explicit allowlisted dbname, and subprocess scenarios override
DATABASE_NAME in the child environment (pydantic-settings gives environment
variables precedence over backend/.env; the child still reads credentials
from .env itself, which this harness never prints).

Preconditions are the operator's responsibility (see README Step 2E):
the two disposable databases must already exist, be empty, and be owned by
the connecting role. This harness never creates, drops, or recreates a
database. Tests that require an empty database skip themselves (loudly)
if it already contains objects.

Scenarios:
    A fresh apply + verify x2 + idempotent re-apply (13 tracking rows)
    B failing-migration rollback (table + tracking row atomic) and resume
    C structural drift: dropped column / permission / index -> verify,
      startup and /health fail, no auto-repair
    D baseline adoption on the second disposable database (001-008 by
      hand, baseline 008 via CLI with --expect-database, apply 009-012)
    E per-capture evaluator cursor with interleaved packet ids
    F two concurrent `migrate apply` processes serialized by advisory lock

Mocked/static equivalents of all of the above already run in the normal
suite (test_migration_runner, test_migration_foundation,
test_module5_live_flow_evaluator). Nothing here has been verified against
a real PostgreSQL server until Step 2E execution actually runs it.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

BACKEND_ROOT = Path(__file__).resolve().parents[1]
RUN_OPT_IN = os.environ.get("NETSHIELD_RUN_POSTGRES_TESTS") == "1"
TARGET_NAME_OK = os.environ.get("NETSHIELD_TEST_DATABASE_NAME") == (
    "netshield_migration_test"
)
SKIP_REASON = (
    "PostgreSQL integration harness is opt-in and unexecuted in the normal "
    "suite: requires NETSHIELD_RUN_POSTGRES_TESTS=1 and "
    "NETSHIELD_TEST_DATABASE_NAME=netshield_migration_test (Step 2E)."
)

TEST_DB = "netshield_migration_test"
BASELINE_DB = "netshield_migration_test_base"
DEV_DB = "netshield"
ALLOWED_TEST_DATABASES = frozenset({TEST_DB, BASELINE_DB})
CLI_TIMEOUT_SECONDS = 300

opt_in = unittest.skipUnless(RUN_OPT_IN and TARGET_NAME_OK, SKIP_REASON)


def assert_name_allowed(dbname):
    """Pure name check (no settings access): only the fixed disposable
    allowlist may ever be targeted; the dev database is always refused."""
    if dbname == DEV_DB or dbname not in ALLOWED_TEST_DATABASES:
        raise AssertionError(
            f"Refusing PostgreSQL test target {dbname!r}: only "
            f"{sorted(ALLOWED_TEST_DATABASES)} are allowed."
        )
    return dbname


def connect(dbname):
    """Connection to an allowlisted disposable database only.

    Credentials come from the normal settings (backend/.env) and are never
    printed or included in assertion/error messages raised here."""
    assert_name_allowed(dbname)
    import psycopg2
    from psycopg2.extras import RealDictCursor

    from app.config import settings

    # dbname is explicit and allowlisted, so the ambient
    # settings.DATABASE_NAME (the dev database in normal runs) is never
    # silently used as the connection target.
    return psycopg2.connect(
        host=settings.DATABASE_HOST,
        port=settings.DATABASE_PORT,
        dbname=dbname,
        user=settings.DATABASE_USER,
        password=settings.DATABASE_PASSWORD,
        cursor_factory=RealDictCursor,
    )


def child_env(dbname):
    """Process environment for subprocess scenarios: DATABASE_NAME is
    overridden before the child starts so its settings (and therefore the
    --expect-database guard) resolve to the disposable target."""
    assert_name_allowed(dbname)
    env = dict(os.environ)
    env["DATABASE_NAME"] = dbname
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_cli(args, dbname, timeout=CLI_TIMEOUT_SECONDS):
    assert_name_allowed(dbname)
    return subprocess.run(
        [sys.executable, "scripts/migrate.py", *args],
        cwd=str(BACKEND_ROOT),
        env=child_env(dbname),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def tracking_count(conn):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT to_regclass('public.schema_migrations') AS reg"
        )
        if cur.fetchone()["reg"] is None:
            return 0
        cur.execute("SELECT count(*) AS n FROM public.schema_migrations")
        return cur.fetchone()["n"]


def object_exists(conn, kind, name):
    with conn.cursor() as cur:
        if kind == "table":
            cur.execute(
                "SELECT to_regclass(%s) AS reg", (f"public.{name}",)
            )
            return cur.fetchone()["reg"] is not None
        if kind == "column":
            table, column = name.split(".")
            cur.execute(
                "SELECT 1 FROM information_schema.columns "
                "WHERE table_schema='public' AND table_name=%s "
                "AND column_name=%s",
                (table, column),
            )
            return cur.fetchone() is not None
        raise ValueError(kind)


def require_empty_disposable(conn, dbname):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT count(*) AS n FROM information_schema.tables "
            "WHERE table_schema='public'"
        )
        public_tables = cur.fetchone()["n"]
    if public_tables:
        raise unittest.SkipTest(
            f"Precondition for {dbname}: an empty disposable database is "
            f"required, but it already contains {public_tables} public "
            "table(s). Provision a fresh disposable database for Step 2E."
        )


def require_fully_applied(conn):
    from app import migration_runner

    migration_runner.apply_pending(conn)


class HarnessSafetyTests(unittest.TestCase):
    """Always-on meta-tests: the harness must refuse unsafe targets even
    when the opt-in variables are set incorrectly. No database contact."""

    def test_dev_database_always_refused(self):
        with self.assertRaises(AssertionError):
            assert_name_allowed(DEV_DB)
        with self.assertRaises(AssertionError):
            assert_name_allowed("postgres")
        with self.assertRaises(AssertionError):
            assert_name_allowed("")

    def test_only_disposable_allowlist_accepted(self):
        self.assertEqual(assert_name_allowed(TEST_DB), TEST_DB)
        self.assertEqual(assert_name_allowed(BASELINE_DB), BASELINE_DB)

    def test_child_env_overrides_database_name_only(self):
        env = child_env(TEST_DB)
        self.assertEqual(env["DATABASE_NAME"], TEST_DB)
        # No other DATABASE_* entry is introduced or altered by the
        # harness: credentials/host/port reach the child only through
        # its own normal settings resolution, and are never copied into
        # test output.
        for key in ("DATABASE_PASSWORD", "DATABASE_USER",
                    "DATABASE_HOST", "DATABASE_PORT"):
            self.assertEqual(env.get(key), os.environ.get(key))

    def test_settings_resolution_cannot_redirect_to_dev(self):
        # connect()/run_cli() never accept a non-allowlisted name even if
        # the ambient resolved settings point at the dev database.
        from app.config import settings

        fake = Mock(
            DATABASE_NAME=DEV_DB,
            DATABASE_HOST=settings.DATABASE_HOST,
            DATABASE_PORT=settings.DATABASE_PORT,
            DATABASE_USER=settings.DATABASE_USER,
            DATABASE_PASSWORD=settings.DATABASE_PASSWORD,
        )
        with patch("app.config.settings", fake):
            with self.assertRaises(AssertionError):
                connect(DEV_DB)

    def test_reason_cleanup_restores_exact_010_definition_statically(self):
        """Static regression guard (real proof runs on PostgreSQL):
        the drift-test cleanup must restore migration 010's exact
        definition — NOT NULL plus the incidents_reason_nonempty CHECK —
        not the bare nullable column that left the disposable DB
        drifted and cascaded failures into later tests' setUp."""
        source = Path(__file__).read_text(encoding="utf-8")
        start = source.index(
            "\n    def test_dropped_incidents_reason_detected(self):"
        )
        end = source.index(
            "\n    def test_removed_permission_seed_detected(self):"
        )
        segment = source[start:end]
        self.assertIn("ALTER COLUMN reason SET NOT NULL", segment)
        self.assertIn("incidents_reason_nonempty", segment)
        self.assertIn("length(btrim(reason)) > 0", segment)
        self.assertIn(
            'self.assertEqual(cur.fetchone()["is_nullable"], "NO")',
            segment,
        )
        self.assertLess(
            segment.index("ADD COLUMN reason TEXT"),
            segment.index("ALTER COLUMN reason SET NOT NULL"),
        )

    def test_scenario_e_cleanup_deletes_dependents_before_sessions(self):
        """Static regression guard for the RestrictViolation failure:
        Scenario E setUp must delete FK dependents (notes, history,
        outbox, incidents, prediction alerts) before evaluator state,
        packets, and finally the capture sessions — otherwise a prior
        run's prediction_alerts row blocks session deletion
        (prediction_alerts_capture_id_fkey ON DELETE RESTRICT)."""
        source = Path(__file__).read_text(encoding="utf-8")
        start = source.index("\n@opt_in\nclass PerCaptureCursorTests")
        end = source.index("def _insert_packet", start)
        segment = source[start:end]
        self.assertNotIn("step2e-capture-%", segment)
        self.assertIn("IN %s", segment)
        tables_in_order = [
            "incident_investigation_notes",
            "incident_status_history",
            "notification_outbox",
            "incidents",
            "prediction_alerts",
            "alert_evaluator_state",
            "network_packets",
            "network_capture_sessions",
        ]
        positions = [
            segment.index(f"DELETE FROM {table}") for table in tables_in_order
        ]
        self.assertEqual(positions, sorted(positions))


@opt_in
class FreshApplyTests(unittest.TestCase):
    """Scenario A: fresh database, 13 migrations, idempotent re-apply."""

    def test_fresh_apply_verify_twice_and_reapply_noop(self):
        conn = connect(TEST_DB)
        try:
            require_empty_disposable(conn, TEST_DB)
        finally:
            conn.close()

        applied = run_cli(
            ["apply", "--expect-database", TEST_DB], TEST_DB
        )
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertIn("Applied migration(s):", applied.stdout)

        conn = connect(TEST_DB)
        try:
            self.assertEqual(tracking_count(conn), 13)
        finally:
            conn.close()

        for _ in range(2):
            verified = run_cli(["verify"], TEST_DB)
            self.assertEqual(verified.returncode, 0, verified.stderr)

        again = run_cli(
            ["apply", "--expect-database", TEST_DB], TEST_DB
        )
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("No pending migrations", again.stdout)

        conn = connect(TEST_DB)
        try:
            self.assertEqual(tracking_count(conn), 13)
        finally:
            conn.close()


@opt_in
class RollbackTests(unittest.TestCase):
    """Scenario B: a failing migration rolls back its table AND its
    tracking row together; earlier migrations stay intact; removing the
    fixture lets the runner resume."""

    FAILING_SQL = (
        "BEGIN;\n"
        "CREATE TABLE public._step2e_rollback_probe (id INTEGER);\n"
        "SELECT 1/0;\n"
        "COMMIT;\n"
    )

    def test_failing_migration_rolls_back_atomically_and_resume(self):
        from app import migration_runner

        conn = connect(TEST_DB)
        tmpdir = tempfile.mkdtemp(prefix="netshield_step2e_migrations_")
        self.addCleanup(shutil.rmtree, tmpdir, ignore_errors=True)
        self.addCleanup(conn.close)
        require_fully_applied(conn)
        self.assertEqual(tracking_count(conn), 13)

        shutil.copytree(
            BACKEND_ROOT / "migrations", tmpdir, dirs_exist_ok=True
        )
        failing = Path(tmpdir) / "013_failing_rollback_probe.sql"
        failing.write_text(self.FAILING_SQL, encoding="utf-8")
        migrations = migration_runner.discover_migrations(tmpdir)
        self.assertEqual(len(migrations), 14)

        with self.assertRaises(migration_runner.SchemaMigrationError):
            migration_runner.apply_pending(conn, migrations=migrations)
        conn.rollback()

        self.assertFalse(
            object_exists(conn, "table", "_step2e_rollback_probe")
        )
        self.assertEqual(tracking_count(conn), 13)
        self.assertTrue(object_exists(conn, "table", "incidents"))

        failing.unlink()
        resumed = migration_runner.discover_migrations(tmpdir)
        self.assertEqual(
            migration_runner.apply_pending(conn, migrations=resumed), []
        )
        migration_runner.verify_schema(conn)


@opt_in
class DriftTests(unittest.TestCase):
    """Scenario C: structural drift fails verify/startup/health and is
    never auto-repaired. Each injection is undone in cleanup."""

    def setUp(self):
        self.conn = connect(TEST_DB)
        self.addCleanup(self.conn.close)
        require_fully_applied(self.conn)

    def _execute(self, sql, params=()):
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
        self.conn.commit()

    def _assert_drift_detected(self, needle):
        from app import migration_runner

        with self.assertRaises(
            migration_runner.SchemaMigrationError
        ) as ctx:
            migration_runner.verify_schema(self.conn)
        self.conn.rollback()
        self.assertIn(needle, str(ctx.exception))

        # Startup must fail closed and /health must report 503 in a child
        # process resolved against the disposable database.
        snippet = (
            "from app.main import startup, health\n"
            "try:\n"
            "    startup()\n"
            "    print('STARTUP_OK')\n"
            "except RuntimeError:\n"
            "    print('STARTUP_FAILED')\n"
            "print(health().status_code)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", snippet],
            cwd=str(BACKEND_ROOT),
            env=child_env(TEST_DB),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertIn("STARTUP_FAILED", proc.stdout)
        self.assertEqual(proc.stdout.strip().splitlines()[-1], "503")

    def test_dropped_incidents_reason_detected(self):
        self.assertTrue(object_exists(self.conn, "column", "incidents.reason"))
        self._execute("ALTER TABLE public.incidents DROP COLUMN reason")
        try:
            self._assert_drift_detected("incidents")
            # No auto-repair: the column is still gone after failed verify.
            self.assertFalse(
                object_exists(self.conn, "column", "incidents.reason")
            )
        finally:
            # Restore the EXACT migration-010 definition. Re-adding a
            # bare nullable column is defective cleanup: 010 backfills
            # reason, then SET NOT NULL (line 32) and adds CHECK
            # incidents_reason_nonempty (lines 36-39). Dropping the
            # column also dropped that constraint, so re-create both.
            # Backfill first so SET NOT NULL succeeds on restored rows.
            self._execute(
                "ALTER TABLE public.incidents ADD COLUMN reason TEXT"
            )
            self._execute(
                "UPDATE public.incidents SET reason = %s "
                "WHERE reason IS NULL OR length(btrim(reason)) = 0",
                ("step2e drift-test restore",),
            )
            self._execute(
                "ALTER TABLE public.incidents "
                "ALTER COLUMN reason SET NOT NULL"
            )
            self._execute(
                "ALTER TABLE public.incidents "
                "ADD CONSTRAINT incidents_reason_nonempty "
                "CHECK (length(btrim(reason)) > 0)"
            )
        # Regression assertions: cleanup restored the exact 010 schema.
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT is_nullable FROM information_schema.columns "
                "WHERE table_schema='public' AND table_name='incidents' "
                "AND column_name='reason'"
            )
            self.assertEqual(cur.fetchone()["is_nullable"], "NO")
            cur.execute(
                "SELECT 1 FROM pg_constraint "
                "WHERE conname='incidents_reason_nonempty' "
                "AND conrelid='public.incidents'::regclass "
                "AND contype='c'"
            )
            self.assertIsNotNone(cur.fetchone())
        from app import migration_runner

        migration_runner.verify_schema(self.conn)

    def test_removed_permission_seed_detected(self):
        self._execute(
            "DELETE FROM permissions WHERE permission_code=%s",
            ("incidents.view",),
        )
        try:
            self._assert_drift_detected("incidents.view")
        finally:
            self._execute(
                "INSERT INTO permissions "
                "(permission_code, module, description) VALUES "
                "('incidents.view', 'incidents', "
                "'View Module 5 incidents') "
                "ON CONFLICT (permission_code) DO NOTHING"
            )
            # The DELETE cascaded the role_permissions mappings granted
            # by migration 008 (administrator, team_lead); restore them
            # so the schema returns to its exact pre-injection state.
            self._execute(
                "INSERT INTO role_permissions (role_id, permission_id) "
                "SELECT r.id, p.id FROM roles r "
                "JOIN permissions p "
                "ON p.permission_code = 'incidents.view' "
                "WHERE r.role_name IN ('administrator', 'team_lead') "
                "ON CONFLICT DO NOTHING"
            )
        from app import migration_runner

        migration_runner.verify_schema(self.conn)

    def test_dropped_required_index_detected(self):
        self._execute("DROP INDEX public.idx_live_packets_capture_cursor")
        try:
            self._assert_drift_detected("idx_live_packets_capture_cursor")
        finally:
            self._execute(
                "CREATE INDEX idx_live_packets_capture_cursor "
                "ON public.network_packets (capture_id, id) "
                "WHERE capture_source = 'live_capture'"
            )
        from app import migration_runner

        migration_runner.verify_schema(self.conn)


@opt_in
class BaselineAdoptionTests(unittest.TestCase):
    """Scenario D: second disposable database pre-provisioned at the
    008-era schema by hand, adopted via CLI baseline 008, then 009-012
    applied by the runner. Incomplete baselines are rejected first."""

    def test_incomplete_rejected_then_baseline_008_and_apply_rest(self):
        from app import migration_runner

        conn = connect(BASELINE_DB)
        self.addCleanup(conn.close)
        require_empty_disposable(conn, BASELINE_DB)

        # Establish the pre-tracking schema through 008 exactly as the
        # historical manual process would have: files executed directly,
        # no tracking rows.
        migrations = migration_runner.discover_migrations()
        upto_008 = [m for m in migrations
                    if migration_runner.version_key(m.version)
                    <= migration_runner.version_key("008")]
        self.assertEqual(len(upto_008), 9)
        for migration in upto_008:
            sql = migration_runner.strip_transaction_wrapper(
                migration.path.read_text(encoding="utf-8"),
                migration.filename,
            )
            with conn.cursor() as cur:
                cur.execute(sql)
            conn.commit()

        # Representative Module 5-era record the 008 schema supports.
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO network_capture_sessions "
                "(id, interface_id, status) VALUES "
                "('step2e-baseline-capture', 'lo0', 'stopped') "
                "ON CONFLICT (id) DO NOTHING"
            )
        conn.commit()

        # Incomplete claim (011 against an 008 schema) is refused and
        # records nothing.
        with self.assertRaises(migration_runner.SchemaMigrationError):
            migration_runner.baseline(conn, "011")
        conn.rollback()
        self.assertEqual(tracking_count(conn), 0)

        # Adopt at 008 through the real CLI guard.
        baselined = run_cli(
            ["baseline", "008", "--expect-database", BASELINE_DB],
            BASELINE_DB,
        )
        self.assertEqual(baselined.returncode, 0, baselined.stderr)
        self.assertEqual(tracking_count(conn), 9)

        with conn.cursor() as cur:
            failures = migration_runner.verify_structure(
                cur, upto_version="008"
            )
        self.assertEqual(failures, [])

        applied = migration_runner.apply_pending(conn)
        self.assertEqual(applied, ["009", "010", "011", "012"])
        migration_runner.verify_schema(conn)
        self.assertEqual(tracking_count(conn), 13)

        verified = run_cli(["verify"], BASELINE_DB)
        self.assertEqual(verified.returncode, 0, verified.stderr)


@opt_in
class PerCaptureCursorTests(unittest.TestCase):
    """Scenario E: interleaved captures advance independently on a real
    database (never previously executed against PostgreSQL)."""

    CAPTURE_A = "step2e-capture-a"
    CAPTURE_B = "step2e-capture-b"
    CAPTURE_C = "step2e-capture-c"

    def setUp(self):
        self.conn = connect(TEST_DB)
        self.addCleanup(self.conn.close)
        require_fully_applied(self.conn)
        with self.conn.cursor() as cur:
            # Delete ONLY rows belonging to the exact test captures, in
            # foreign-key order. prediction_alerts.capture_id RESTRICT-
            # references the sessions, incidents.alert_id and
            # notification_outbox.alert_id RESTRICT-reference the alerts,
            # and incident notes/status history/notification outbox
            # RESTRICT-reference incidents — deleting sessions first
            # raises RestrictViolation once a prior run left alerts.
            capture_ids = (self.CAPTURE_A, self.CAPTURE_B, self.CAPTURE_C)
            test_alerts = (
                "SELECT id FROM prediction_alerts "
                "WHERE capture_id IN %s"
            )
            test_incidents = (
                f"SELECT id FROM incidents WHERE alert_id IN ({test_alerts})"
            )
            cur.execute(
                "DELETE FROM incident_investigation_notes "
                f"WHERE incident_id IN ({test_incidents})",
                (capture_ids,),
            )
            cur.execute(
                "DELETE FROM incident_status_history "
                f"WHERE incident_id IN ({test_incidents})",
                (capture_ids,),
            )
            cur.execute(
                "DELETE FROM notification_outbox "
                f"WHERE alert_id IN ({test_alerts}) "
                f"OR incident_id IN ({test_incidents})",
                (capture_ids, capture_ids),
            )
            cur.execute(
                "DELETE FROM incidents "
                f"WHERE alert_id IN ({test_alerts})",
                (capture_ids,),
            )
            cur.execute(
                "DELETE FROM prediction_alerts "
                "WHERE capture_id IN %s",
                (capture_ids,),
            )
            cur.execute(
                "DELETE FROM alert_evaluator_state "
                "WHERE capture_id IN %s",
                (capture_ids,),
            )
            cur.execute(
                "DELETE FROM network_packets WHERE capture_id IN %s",
                (capture_ids,),
            )
            cur.execute(
                "DELETE FROM network_capture_sessions WHERE id IN %s",
                (capture_ids,),
            )
            for capture_id in (self.CAPTURE_A, self.CAPTURE_B, self.CAPTURE_C):
                cur.execute(
                    "INSERT INTO network_capture_sessions "
                    "(id, interface_id, status) VALUES (%s, 'lo0', "
                    "'running')",
                    (capture_id,),
                )
        self.conn.commit()

    def _insert_packet(self, capture_id, frame_number, ts):
        with self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO network_packets "
                "(packet_timestamp, source_ip, destination_ip, "
                "source_port, destination_port, protocol, packet_size, "
                "capture_id, frame_number, capture_source) VALUES "
                "(%s, '10.0.0.1', '10.0.0.2', 40000, 80, 'TCP', 100, "
                "%s, %s, 'live_capture') RETURNING id",
                (ts, capture_id, frame_number),
            )
            packet_id = cur.fetchone()["id"]
        self.conn.commit()
        return packet_id

    def _cursor(self, capture_id):
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT last_packet_id FROM alert_evaluator_state "
                "WHERE capture_id=%s",
                (capture_id,),
            )
            row = cur.fetchone()
        return None if row is None else row["last_packet_id"]

    def _alert_count(self):
        with self.conn.cursor() as cur:
            cur.execute("SELECT count(*) AS n FROM prediction_alerts")
            return cur.fetchone()["n"]

    def test_interleaved_captures_advance_independently(self):
        from app.repositories import live_flow_evaluator_repo

        base = datetime.now(timezone.utc)
        a1 = self._insert_packet(self.CAPTURE_A, 1, base)
        b1 = self._insert_packet(self.CAPTURE_B, 2, base + timedelta(seconds=1))
        a2 = self._insert_packet(self.CAPTURE_A, 3, base + timedelta(seconds=2))
        b2 = self._insert_packet(self.CAPTURE_B, 4, base + timedelta(seconds=3))
        self.assertLess(a1, b1)
        self.assertLess(b1, a2)
        self.assertLess(a2, b2)

        result_a = live_flow_evaluator_repo.evaluate_capture(
            self.conn, self.CAPTURE_A, now=base + timedelta(minutes=5)
        )
        result_b = live_flow_evaluator_repo.evaluate_capture(
            self.conn, self.CAPTURE_B, now=base + timedelta(minutes=5)
        )
        self.assertEqual(result_a["last_packet_id"], a2)
        self.assertEqual(result_b["last_packet_id"], b2)
        self.assertEqual(self._cursor(self.CAPTURE_A), a2)
        self.assertEqual(self._cursor(self.CAPTURE_B), b2)

        # Empty capture C: migration 012's trigger created C's state row
        # at capture creation (setUp INSERT) with its per-capture MAX,
        # i.e. 0. Evaluation therefore takes the processing path over
        # zero packets ("processed", nothing scored, cursor stays 0) —
        # NOT the lazy "initialized" path, which only runs when the
        # state row is missing. Assert the trigger initialization
        # explicitly before evaluating.
        self.assertEqual(self._cursor(self.CAPTURE_C), 0)
        result_c = live_flow_evaluator_repo.evaluate_capture(
            self.conn, self.CAPTURE_C, now=base + timedelta(minutes=5)
        )
        self.assertEqual(result_c["status"], "processed")
        self.assertEqual(result_c["scored_flows"], 0)
        self.assertEqual(result_c["last_packet_id"], 0)
        self.assertEqual(self._cursor(self.CAPTURE_C), 0)

        # Missing-state recovery: with C's state row removed, the
        # evaluator's lazy initialization must re-create it at C's own
        # per-capture MAX (still 0) without disturbing A or B.
        with self.conn.cursor() as cur:
            cur.execute(
                "DELETE FROM alert_evaluator_state WHERE capture_id=%s",
                (self.CAPTURE_C,),
            )
        self.conn.commit()
        self.assertIsNone(self._cursor(self.CAPTURE_C))
        recovered_c = live_flow_evaluator_repo.evaluate_capture(
            self.conn, self.CAPTURE_C, now=base + timedelta(minutes=5)
        )
        self.assertEqual(recovered_c["status"], "initialized")
        self.assertEqual(self._cursor(self.CAPTURE_C), 0)
        self.assertEqual(self._cursor(self.CAPTURE_A), a2)
        self.assertEqual(self._cursor(self.CAPTURE_B), b2)

        # One more A packet advances only A.
        a3 = self._insert_packet(
            self.CAPTURE_A, 5, base + timedelta(seconds=4)
        )
        live_flow_evaluator_repo.evaluate_capture(
            self.conn, self.CAPTURE_A, now=base + timedelta(minutes=6)
        )
        self.assertEqual(self._cursor(self.CAPTURE_A), a3)
        self.assertEqual(self._cursor(self.CAPTURE_B), b2)

        # Restart simulation: fresh connection, re-evaluate A; no rows are
        # reprocessed and no duplicate prediction alerts appear.
        alerts_before = self._alert_count()
        self.conn.close()
        self.conn = connect(TEST_DB)
        again = live_flow_evaluator_repo.evaluate_capture(
            self.conn, self.CAPTURE_A, now=base + timedelta(minutes=7)
        )
        self.assertEqual(again["scored_flows"], 0)
        self.assertEqual(self._alert_count(), alerts_before)
        self.assertEqual(self._cursor(self.CAPTURE_A), a3)


@opt_in
class ConcurrentRunnerTests(unittest.TestCase):
    """Scenario F: two concurrent CLI apply processes against one fresh
    disposable database serialize on the advisory lock; exactly 13
    tracking rows remain; a subprocess timeout bounds any hang."""

    def test_concurrent_applies_serialize_to_13_rows(self):
        conn = connect(TEST_DB)
        try:
            require_empty_disposable(conn, TEST_DB)
        finally:
            conn.close()

        processes = [
            subprocess.Popen(
                [
                    sys.executable, "scripts/migrate.py", "apply",
                    "--expect-database", TEST_DB,
                ],
                cwd=str(BACKEND_ROOT),
                env=child_env(TEST_DB),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(2)
        ]
        outputs = []
        for proc in processes:
            try:
                outputs.append(proc.communicate(timeout=CLI_TIMEOUT_SECONDS))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                self.fail(
                    "Concurrent migration process exceeded "
                    f"{CLI_TIMEOUT_SECONDS}s timeout (possible advisory "
                    "lock deadlock/hang)."
                )
        for proc, (_, stderr) in zip(processes, outputs):
            self.assertEqual(proc.returncode, 0, stderr)

        conn = connect(TEST_DB)
        try:
            self.assertEqual(tracking_count(conn), 13)
        finally:
            conn.close()

        verified = run_cli(["verify"], TEST_DB)
        self.assertEqual(verified.returncode, 0, verified.stderr)


if __name__ == "__main__":
    unittest.main()
