"""Unit tests for the migration runner, baseline adoption, startup
verification, and /health behaviour, using a fake in-memory connection.

No PostgreSQL database is contacted: these tests verify runner logic,
transaction staging/commit/rollback behaviour against the fake, and
startup/health wiring. They do NOT prove migrations apply successfully
against a real PostgreSQL instance.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from app import migration_runner
from app.migration_runner import (
    SchemaMigrationError,
    apply_pending,
    baseline,
    checksum_bytes,
    discover_migrations,
    strip_transaction_wrapper,
    verify_schema,
)


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.last_sql = ""
        self.last_params = None
        self._one = None
        self._all = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.last_sql = sql
        self.last_params = params
        self.conn._execute(sql, params, self)

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._all


class FakeConnection:
    """Minimal transactional fake: tracking inserts and executed SQL are
    staged per-transaction and only become visible on commit()."""

    def __init__(self, applied=None, table_exists=False):
        self.applied = {
            version: dict(row) for version, row in (applied or {}).items()
        }
        self.table_exists = table_exists
        self.failing_probes = set()
        self.fail_substring = None
        self.events = []
        self.committed_sql = []
        self._txn_applied = None
        self._txn_table_exists = None
        self._txn_sql = []
        # Structural-drift fixtures default to the full expected contract
        # (derived from migration_runner's spec); tests mutate copies.
        self.schema_columns = [
            {
                "table_name": table,
                "column_name": column,
                "type_name": type_name,
                "notnull": not_null,
            }
            for (table, column), (_v, type_name, not_null) in sorted(
                migration_runner._expected_columns(None).items()
            )
        ]
        self.schema_constraints = [
            {
                "conname": name,
                "contype": contype,
                "table_name": table,
                "definition": definition,
            }
            for (_f, to_version, name, table, contype, definition)
            in migration_runner.EXPECTED_CONSTRAINTS
            if to_version is None
        ]
        self.schema_indexes = [
            {
                "indexname": name,
                "tablename": table,
                "indexdef": (
                    f"CREATE {'UNIQUE ' if unique else ''}INDEX {name} "
                    f"ON public.{table} USING btree (id)"
                ),
            }
            for (_v, name, table, unique) in migration_runner.EXPECTED_INDEXES
        ]
        self.permissions = {
            code
            for codes in migration_runner.EXPECTED_PERMISSIONS.values()
            for code in codes
        }
        self.roles = {"administrator", "security_analyst", "team_lead"}
        self.clearance_levels = {
            "Public", "Internal", "Confidential", "Restricted"
        }
        self.gates_rows = [{"id": 1}]
        self.classification_rows = [{"resource_key": "network.alerts"}]
        self.functions = [
            {
                "proname": "initialize_alert_evaluator_state",
                "definition": (
                    "CREATE FUNCTION public.initialize_alert_evaluator_state() "
                    "… WHERE capture_id = NEW.id "
                    "AND capture_source = 'live_capture' …"
                ),
            }
        ]

    def cursor(self):
        return FakeCursor(self)

    def _begin_txn(self):
        if self._txn_applied is None:
            self._txn_applied = {
                v: dict(r) for v, r in self.applied.items()
            }
            self._txn_table_exists = self.table_exists
            self._txn_sql = []

    def commit(self):
        self.events.append(("commit",))
        if self._txn_applied is not None:
            self.applied = self._txn_applied
            self.table_exists = self._txn_table_exists
            self.committed_sql.extend(self._txn_sql)
            self._txn_applied = None
            self._txn_table_exists = None
            self._txn_sql = []

    def rollback(self):
        self.events.append(("rollback",))
        self._txn_applied = None
        self._txn_table_exists = None
        self._txn_sql = []

    def _current_applied(self):
        return self._txn_applied if self._txn_applied is not None else self.applied

    def _current_table_exists(self):
        if self._txn_table_exists is not None:
            return self._txn_table_exists
        return self.table_exists

    def _probe_ok(self, params):
        key = tuple(params) if isinstance(params, (list, tuple)) else params
        return key not in self.failing_probes

    def _execute(self, sql, params, cursor):
        self._begin_txn()
        self.events.append(("execute", sql, params))
        normalized = " ".join(sql.lower().split())
        if self.fail_substring and self.fail_substring in sql:
            raise RuntimeError("simulated migration failure")
        self._txn_sql.append(sql)
        cursor._one = None
        cursor._all = []
        if "to_regclass" in normalized:
            cursor._one = {
                "regclass": "schema_migrations"
                if self._current_table_exists()
                else None
            }
        elif "create table if not exists public.schema_migrations" in normalized:
            self._txn_table_exists = True
        elif "insert into public.schema_migrations" in normalized:
            version, filename, checksum = params
            self._txn_applied[version] = {
                "filename": filename,
                "checksum": checksum,
            }
        elif "from public.schema_migrations" in normalized:
            cursor._all = [
                {"version": v, "filename": r["filename"], "checksum": r["checksum"]}
                for v, r in sorted(self._current_applied().items())
            ]
        elif "format_type" in normalized:
            cursor._all = list(self.schema_columns)
        elif "pg_get_constraintdef" in normalized:
            cursor._all = list(self.schema_constraints)
        elif "select indexname, tablename, indexdef from pg_indexes" in normalized:
            cursor._all = list(self.schema_indexes)
        elif "pg_get_functiondef" in normalized:
            cursor._all = list(self.functions)
        elif "select permission_code from public.permissions" in normalized:
            cursor._all = [
                {"permission_code": code} for code in sorted(self.permissions)
            ]
        elif "select role_name from public.roles" in normalized:
            cursor._all = [{"role_name": r} for r in sorted(self.roles)]
        elif "select clearance_level from public.security_clearance_levels" in normalized:
            cursor._all = [
                {"clearance_level": level}
                for level in sorted(self.clearance_levels)
            ]
        elif (
            "select id from public.module5_operational_gates" in normalized
        ):
            cursor._all = list(self.gates_rows)
            cursor._one = self.gates_rows[0] if self.gates_rows else None
        elif "from public.security_resource_classifications" in normalized:
            cursor._all = list(self.classification_rows)
            cursor._one = self.classification_rows[0] if self.classification_rows else None
        elif "count(*) as count from permissions" in normalized:
            cursor._one = {"count": 99}
        elif "as ok" in normalized:
            cursor._one = {"ok": self._probe_ok(params)}
        # advisory lock and migration bodies: no result rows needed


def applied_map(migrations):
    return {
        m.version: {"filename": m.filename, "checksum": m.checksum}
        for m in migrations
    }


class DiscoveryAndChecksumTests(unittest.TestCase):
    def test_real_migration_order_includes_001b(self):
        versions = [m.version for m in discover_migrations()]
        self.assertEqual(
            versions,
            ["001", "001b", "002", "003", "004", "005", "006", "007",
             "008", "009", "010", "011", "012"],
        )

    def test_discovery_sorts_by_number_then_suffix(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("010_c.sql", "002_b.sql", "001b_b.sql", "001_a.sql"):
                Path(tmp, name).write_text("SELECT 1;\n", encoding="utf-8")
            versions = [m.version for m in discover_migrations(tmp)]
        self.assertEqual(versions, ["001", "001b", "002", "010"])

    def test_discovery_rejects_duplicate_version_and_bad_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "001_a.sql").write_text("SELECT 1;\n")
            Path(tmp, "001_b.sql").write_text("SELECT 1;\n")
            with self.assertRaises(SchemaMigrationError):
                discover_migrations(tmp)
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "random.sql").write_text("SELECT 1;\n")
            with self.assertRaises(SchemaMigrationError):
                discover_migrations(tmp)

    def test_checksum_is_sha256_of_file_bytes(self):
        self.assertEqual(
            checksum_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "001_x.sql")
            path.write_bytes(b"SELECT 1;\n")
            first = migration_runner.checksum_file(path)
            path.write_bytes(b"SELECT 2;\n")
            self.assertNotEqual(first, migration_runner.checksum_file(path))
            self.assertEqual(
                first, hashlib.sha256(b"SELECT 1;\n").hexdigest()
            )


class WrapperStripTests(unittest.TestCase):
    def test_all_real_migrations_have_expected_wrapper(self):
        for migration in discover_migrations():
            with self.subTest(migration=migration.filename):
                stripped = strip_transaction_wrapper(
                    migration.path.read_text(encoding="utf-8"),
                    migration.filename,
                )
                lines = [line.strip() for line in stripped.splitlines()]
                self.assertNotIn("BEGIN;", lines)
                self.assertNotIn("COMMIT;", lines)

    def test_strip_preserves_migration_body(self):
        sql = discover_migrations()[2].path.read_text(encoding="utf-8")
        stripped = strip_transaction_wrapper(sql, "002_packet_analysis.sql")
        self.assertIn("uq_network_packets_import_key", stripped)
        self.assertIn("ADD COLUMN IF NOT EXISTS capture_id", stripped)

    def test_strip_refuses_unexpected_wrappers(self):
        for bad in (
            "SELECT 1;\nCOMMIT;\n",
            "BEGIN;\nSELECT 1;\n",
            "BEGIN;\nBEGIN;\nSELECT 1;\nCOMMIT;\n",
            "BEGIN;\nSELECT 1;\nROLLBACK;\nCOMMIT;\n",
        ):
            with self.subTest(sql=bad):
                with self.assertRaises(SchemaMigrationError):
                    strip_transaction_wrapper(bad, "bad.sql")


class MigrationSafetyStaticTests(unittest.TestCase):
    def test_no_unsafe_transaction_control_in_any_migration(self):
        for migration in discover_migrations():
            with self.subTest(migration=migration.filename):
                lines = [
                    line.strip()
                    for line in migration.path.read_text(
                        encoding="utf-8"
                    ).splitlines()
                ]
                self.assertNotIn("ROLLBACK;", lines)
                self.assertNotIn("START TRANSACTION;", lines)
                self.assertFalse(
                    any("CONCURRENTLY" in line.upper() for line in lines),
                    "CONCURRENTLY cannot run inside the runner transaction",
                )

    def test_migrations_009_to_011_keep_single_transaction_wrapper(self):
        for migration in discover_migrations():
            if migration.version not in {"009", "010", "011"}:
                continue
            with self.subTest(migration=migration.filename):
                stripped = strip_transaction_wrapper(
                    migration.path.read_text(encoding="utf-8"),
                    migration.filename,
                )
                self.assertIn("ALTER TABLE", stripped.upper())


class VerifySchemaTests(unittest.TestCase):
    def setUp(self):
        self.migrations = discover_migrations()

    def test_missing_tracking_table_is_reported(self):
        conn = FakeConnection(table_exists=False)
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("schema_migrations", str(ctx.exception))
        self.assertIn("migrate.py apply", str(ctx.exception))

    def test_missing_migration_is_reported_with_first_missing(self):
        conn = FakeConnection(
            applied=applied_map(self.migrations[:1]), table_exists=True
        )
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("001b", str(ctx.exception))
        self.assertIn("not applied", str(ctx.exception))

    def test_checksum_mismatch_is_reported(self):
        applied = applied_map(self.migrations)
        applied["001"] = {
            "filename": "001_init.sql",
            "checksum": "0" * 64,
        }
        conn = FakeConnection(applied=applied, table_exists=True)
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("Checksum mismatch", str(ctx.exception))
        self.assertIn("001_init.sql", str(ctx.exception))

    def test_out_of_order_application_is_rejected(self):
        selected = [self.migrations[0], self.migrations[2]]  # 001, 002
        conn = FakeConnection(
            applied=applied_map(selected), table_exists=True
        )
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("out of order", str(ctx.exception))
        self.assertIn("001b", str(ctx.exception))

    def test_recorded_unknown_migration_is_rejected(self):
        applied = applied_map(self.migrations)
        applied["099"] = {"filename": "099_gone.sql", "checksum": "f" * 64}
        conn = FakeConnection(applied=applied, table_exists=True)
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("099", str(ctx.exception))

    def test_fully_applied_schema_verifies(self):
        conn = FakeConnection(
            applied=applied_map(self.migrations), table_exists=True
        )
        statuses = verify_schema(conn, self.migrations)
        self.assertTrue(all(s.applied and s.checksum_ok for s in statuses))


class ApplyPendingTests(unittest.TestCase):
    def setUp(self):
        self.migrations = discover_migrations()

    def test_apply_records_each_migration_atomically(self):
        subset = self.migrations[:3]
        conn = FakeConnection()
        applied = apply_pending(conn, subset)
        self.assertEqual(applied, ["001", "001b", "002"])
        self.assertEqual(set(conn.applied), {"001", "001b", "002"})
        for migration in subset:
            self.assertEqual(
                conn.applied[migration.version]["checksum"],
                migration.checksum,
            )
        # Atomicity: each migration body and its tracking INSERT share one
        # transaction (no commit between them), then exactly one commit.
        kinds = [event[0] for event in conn.events]
        for i, event in enumerate(conn.events):
            if event[0] == "execute" and "insert into public.schema_migrations" in " ".join(event[1].lower().split()):
                self.assertEqual(kinds[i + 1], "commit")
        committed = "\n".join(conn.committed_sql)
        self.assertNotIn("\nBEGIN;", "\n" + committed)
        self.assertIn("uq_network_packets_import_key", committed)

    def test_already_applied_migrations_are_skipped(self):
        conn = FakeConnection(
            applied=applied_map(self.migrations), table_exists=True
        )
        applied = apply_pending(conn, self.migrations)
        self.assertEqual(applied, [])
        committed = "\n".join(conn.committed_sql)
        self.assertNotIn("prediction_alerts", committed)
        self.assertNotIn("CREATE TABLE IF NOT EXISTS roles", committed)

    def test_checksum_mismatch_refuses_apply(self):
        applied = applied_map(self.migrations[:1])
        applied["001"]["checksum"] = "0" * 64
        conn = FakeConnection(applied=applied, table_exists=True)
        with self.assertRaises(SchemaMigrationError):
            apply_pending(conn, self.migrations)

    def test_failure_rolls_back_and_stops(self):
        subset = self.migrations[:4]
        conn = FakeConnection()
        conn.fail_substring = "uq_network_packets_import_key"
        with self.assertRaises(SchemaMigrationError) as ctx:
            apply_pending(conn, subset)
        self.assertIn("002_packet_analysis.sql", str(ctx.exception))
        self.assertIn("rolled back", str(ctx.exception))
        # 001/001b committed; 002 neither recorded nor committed; 003 not run.
        self.assertEqual(set(conn.applied), {"001", "001b"})
        committed = "\n".join(conn.committed_sql)
        self.assertNotIn("uq_network_packets_import_key", committed)
        self.assertNotIn("idx_network_packets_timestamp", committed)
        self.assertIn(("rollback",), conn.events)


class TrackingTableConcurrencyTests(unittest.TestCase):
    """Regression tests for the concurrent-tracking-table race: two
    processes starting `apply` against a fresh database both ran
    ``CREATE TABLE IF NOT EXISTS schema_migrations`` before either took
    the advisory lock, racing in the catalog
    (pg_type_typname_nsp_index unique violation on real PostgreSQL).
    The fake connection cannot reproduce the catalog race itself; these
    tests pin the corrected lock ordering (advisory xact lock BEFORE the
    tracking-table DDL, in the same transaction) on every entry path.
    The real two-process proof remains the opt-in PostgreSQL harness
    scenario F, which must be rerun against a fresh disposable database.
    """

    @staticmethod
    def _execute_events(conn):
        return [e for e in conn.events if e[0] == "execute"]

    def _assert_lock_before_tracking_ddl(self, conn):
        events = self._execute_events(conn)
        lock_indexes = [
            i for i, e in enumerate(events)
            if "pg_advisory_xact_lock" in e[1]
        ]
        ddl_indexes = [
            i for i, e in enumerate(events)
            if "create table if not exists public.schema_migrations"
            in " ".join(e[1].lower().split())
        ]
        self.assertTrue(lock_indexes, "no advisory lock executed")
        self.assertTrue(ddl_indexes, "no tracking-table DDL executed")
        self.assertLess(min(lock_indexes), min(ddl_indexes))
        lock_event = events[min(lock_indexes)]
        self.assertEqual(
            lock_event[2], (migration_runner.ADVISORY_LOCK_KEY,)
        )

    def test_ensure_tracking_table_acquires_lock_before_ddl(self):
        conn = FakeConnection(table_exists=False)
        migration_runner.ensure_tracking_table(conn)
        self.assertTrue(conn.table_exists)
        self._assert_lock_before_tracking_ddl(conn)

    def test_apply_pending_fresh_db_locks_first_and_reapply_is_noop(self):
        conn = FakeConnection(table_exists=False)
        applied = apply_pending(conn)
        self.assertEqual(len(applied), 13)
        self.assertEqual(len(conn.applied), 13)
        self._assert_lock_before_tracking_ddl(conn)

        events_before = len(self._execute_events(conn))
        self.assertEqual(apply_pending(conn), [])
        inserts = [
            e for e in self._execute_events(conn)
            if "insert into public.schema_migrations"
            in " ".join(e[1].lower().split())
        ]
        self.assertEqual(len(inserts), 13)
        self.assertGreater(len(self._execute_events(conn)), events_before)

    def test_second_creator_is_serialized_after_first(self):
        # Simulated serialized interleaving: creator B starts only after
        # creator A committed the tracking table (which is what the
        # advisory lock guarantees on a real server). B must still lock
        # before its DDL and must not error or duplicate anything.
        conn_a = FakeConnection(table_exists=False)
        migration_runner.ensure_tracking_table(conn_a)
        conn_b = FakeConnection(table_exists=True)
        migration_runner.ensure_tracking_table(conn_b)
        self._assert_lock_before_tracking_ddl(conn_a)
        self._assert_lock_before_tracking_ddl(conn_b)
        self.assertTrue(conn_a.table_exists)
        self.assertTrue(conn_b.table_exists)

    def test_baseline_path_also_locks_before_tracking_ddl(self):
        conn = FakeConnection(table_exists=False)
        self.assertEqual(baseline(conn, "001b"), ["001", "001b"])
        self._assert_lock_before_tracking_ddl(conn)


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.migrations = discover_migrations()

    def test_baseline_records_without_executing_migrations(self):
        conn = FakeConnection()
        recorded = baseline(conn, "002", self.migrations)
        self.assertEqual(recorded, ["001", "001b", "002"])
        committed = "\n".join(conn.committed_sql)
        self.assertNotIn("CREATE TABLE IF NOT EXISTS roles", committed)
        self.assertNotIn("CREATE TABLE IF NOT EXISTS public.network_packets", committed)
        for version in recorded:
            migration = next(m for m in self.migrations if m.version == version)
            self.assertEqual(
                conn.applied[version]["checksum"], migration.checksum
            )
        # All baseline inserts land in a single transaction/commit.
        insert_indexes = [
            i
            for i, event in enumerate(conn.events)
            if event[0] == "execute"
            and "insert into public.schema_migrations" in " ".join(event[1].lower().split())
        ]
        between = conn.events[insert_indexes[0] : insert_indexes[-1] + 1]
        self.assertNotIn(("commit",), between[:-1] if len(between) > 1 else [])

    def test_baseline_refuses_incomplete_schema(self):
        conn = FakeConnection()
        conn.failing_probes.add(("network_packets", "import_key"))
        with self.assertRaises(SchemaMigrationError) as ctx:
            baseline(conn, "002", self.migrations)
        self.assertIn("import_key", str(ctx.exception))
        self.assertEqual(conn.applied, {})

    def test_baseline_refuses_when_history_exists(self):
        conn = FakeConnection(
            applied=applied_map(self.migrations[:1]), table_exists=True
        )
        with self.assertRaises(SchemaMigrationError) as ctx:
            baseline(conn, "002", self.migrations)
        self.assertIn("already contains records", str(ctx.exception))

    def test_baseline_refuses_unknown_version(self):
        conn = FakeConnection()
        with self.assertRaises(SchemaMigrationError):
            baseline(conn, "999", self.migrations)


class SchemaDriftTests(unittest.TestCase):
    def setUp(self):
        self.migrations = discover_migrations()

    def _conn(self):
        return FakeConnection(
            applied=applied_map(self.migrations), table_exists=True
        )

    def test_correct_schema_passes(self):
        statuses = verify_schema(self._conn(), self.migrations)
        self.assertEqual(len(statuses), len(self.migrations))

    def test_missing_table_fails(self):
        conn = self._conn()
        conn.schema_columns = [
            r for r in conn.schema_columns if r["table_name"] != "incidents"
        ]
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("table public.incidents is missing", str(ctx.exception))

    def test_missing_column_fails(self):
        conn = self._conn()
        conn.schema_columns = [
            r
            for r in conn.schema_columns
            if not (
                r["table_name"] == "prediction_alerts"
                and r["column_name"] == "prediction_rationale"
            )
        ]
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("[009] column public.prediction_alerts.prediction_rationale is missing", str(ctx.exception))

    def test_missing_live_packets_cursor_index_fails(self):
        # Regression (real-PostgreSQL Scenario C): this index was created
        # by 008 but missing from EXPECTED_INDEXES, so dropping it went
        # undetected. The verifier must report it by name and version.
        conn = self._conn()
        conn.schema_indexes = [
            r for r in conn.schema_indexes
            if r["indexname"] != "idx_live_packets_capture_cursor"
        ]
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn(
            "[008] index idx_live_packets_capture_cursor on "
            "public.network_packets is missing",
            str(ctx.exception),
        )

    def test_all_created_indexes_are_in_structural_contract(self):
        # Every index created by the migration files must be required by
        # EXPECTED_INDEXES (and vice versa), so no created index can be
        # silently dropped without drift detection noticing.
        import re

        created = set()
        for migration in self.migrations:
            sql = migration.path.read_text(encoding="utf-8")
            created.update(
                re.findall(
                    r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+"
                    r"(?:IF\s+NOT\s+EXISTS\s+)?(\w+)",
                    sql,
                    flags=re.IGNORECASE,
                )
            )
        expected = {
            name for _v, name, _t, _u in migration_runner.EXPECTED_INDEXES
        }
        self.assertEqual(
            created,
            expected,
            "index contract mismatch: "
            f"created-not-required={sorted(created - expected)}, "
            f"required-not-created={sorted(expected - created)}",
        )
        self.assertIn(
            ("008", "idx_live_packets_capture_cursor",
             "network_packets", False),
            migration_runner.EXPECTED_INDEXES,
        )

    def test_incorrect_type_fails(self):
        conn = self._conn()
        for row in conn.schema_columns:
            if row["table_name"] == "network_packets" and row["column_name"] == "protocol":
                row["type_name"] = "character varying(100)"
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("network_packets.protocol has type", str(ctx.exception))

    def test_incorrect_nullability_fails(self):
        conn = self._conn()
        for row in conn.schema_columns:
            if row["table_name"] == "incidents" and row["column_name"] == "reason":
                row["notnull"] = False
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("incidents.reason is nullable, expected NOT NULL", str(ctx.exception))

    def test_missing_index_and_constraint_fail(self):
        conn = self._conn()
        conn.schema_indexes = [
            r for r in conn.schema_indexes if r["indexname"] != "idx_prediction_alerts_detected"
        ]
        conn.schema_constraints = [
            r
            for r in conn.schema_constraints
            if r["conname"] != "prediction_alerts_flow_model_policy_unique"
        ]
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        message = str(ctx.exception)
        self.assertIn("idx_prediction_alerts_detected", message)
        self.assertIn("prediction_alerts_flow_model_policy_unique", message)

    def test_missing_permission_and_singleton_fail(self):
        conn = self._conn()
        conn.permissions.discard("incidents.manage")
        conn.gates_rows = []
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        message = str(ctx.exception)
        self.assertIn("permission seed 'incidents.manage'", message)
        self.assertIn("module5_operational_gates id=1 is missing", message)

    def test_missing_evaluator_function_logic_fails(self):
        conn = self._conn()
        conn.functions = []
        with self.assertRaises(SchemaMigrationError) as ctx:
            verify_schema(conn, self.migrations)
        self.assertIn("[012] function initialize_alert_evaluator_state", str(ctx.exception))

    def test_apply_refuses_when_applied_schema_has_drifted(self):
        applied = applied_map(self.migrations[:8])  # through 008
        conn = FakeConnection(applied=applied, table_exists=True)
        for row in conn.schema_columns:
            if row["table_name"] == "roles" and row["column_name"] == "role_name":
                row["type_name"] = "character varying(10)"
        with self.assertRaises(SchemaMigrationError) as ctx:
            apply_pending(conn, self.migrations)
        self.assertIn("Schema drift detected", str(ctx.exception))
        self.assertEqual(set(conn.applied), set(applied))
        committed = "\n".join(conn.committed_sql)
        self.assertNotIn("prediction_alerts_flow_model_policy_unique", committed)


class StartupAndHealthTests(unittest.TestCase):
    def setUp(self):
        from app import main

        self.main = main
        self.migrations = discover_migrations()
        self._previous_verified = main._schema_verified
        main._schema_verified = False

    def tearDown(self):
        self.main._schema_verified = self._previous_verified

    def _patches(self, conn):
        evaluator = Mock()
        return evaluator, [
            patch.object(self.main, "init_pool", Mock()),
            patch.object(self.main, "get_connection", Mock(return_value=conn)),
            patch.object(self.main, "put_connection", Mock()),
            patch.object(self.main, "live_flow_evaluator", evaluator),
        ]

    def test_startup_refuses_incomplete_schema_and_skips_evaluator(self):
        conn = FakeConnection(table_exists=False)
        evaluator, patches = self._patches(conn)
        for patcher in patches:
            patcher.start()
        try:
            with self.assertRaises(RuntimeError) as ctx:
                self.main.startup()
        finally:
            for patcher in patches:
                patcher.stop()
        self.assertIn("schema verification failed", str(ctx.exception))
        evaluator.start.assert_not_called()
        self.assertFalse(self.main._schema_verified)

    def test_startup_refuses_checksum_mismatch(self):
        applied = applied_map(self.migrations)
        applied["008"]["checksum"] = "0" * 64
        conn = FakeConnection(applied=applied, table_exists=True)
        evaluator, patches = self._patches(conn)
        for patcher in patches:
            patcher.start()
        try:
            with self.assertRaises(RuntimeError):
                self.main.startup()
        finally:
            for patcher in patches:
                patcher.stop()
        evaluator.start.assert_not_called()

    def test_startup_success_starts_evaluator_without_applying(self):
        conn = FakeConnection(
            applied=applied_map(self.migrations), table_exists=True
        )
        evaluator, patches = self._patches(conn)
        for patcher in patches:
            patcher.start()
        try:
            self.main.startup()
        finally:
            for patcher in patches:
                patcher.stop()
        evaluator.start.assert_called_once()
        self.assertTrue(self.main._schema_verified)
        executed = [
            " ".join(event[1].lower().split())
            for event in conn.events
            if event[0] == "execute"
        ]
        self.assertTrue(executed)
        for sql in executed:
            self.assertTrue(sql.startswith("select"), sql)

    def test_startup_refuses_schema_drift_and_skips_evaluator(self):
        conn = FakeConnection(
            applied=applied_map(self.migrations), table_exists=True
        )
        conn.gates_rows = []
        evaluator, patches = self._patches(conn)
        for patcher in patches:
            patcher.start()
        try:
            with self.assertRaises(RuntimeError) as ctx:
                self.main.startup()
        finally:
            for patcher in patches:
                patcher.stop()
        self.assertIn("Schema drift", str(ctx.exception))
        evaluator.start.assert_not_called()
        self.assertFalse(self.main._schema_verified)

    def test_health_unhealthy_before_verification(self):
        response = self.main.health()
        self.assertEqual(response.status_code, 503)
        body = json.loads(response.body)
        self.assertEqual(body["status"], "unhealthy")
        self.assertEqual(
            set(body), {"status", "service", "schema_migrations"}
        )

    def test_health_healthy_after_verification(self):
        self.main._schema_verified = True
        response = self.main.health()
        self.assertEqual(response.status_code, 200)
        body = json.loads(response.body)
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["schema_migrations"], "verified")


class CliSmokeTests(unittest.TestCase):
    def _load_cli(self):
        path = Path(__file__).resolve().parents[1] / "scripts" / "migrate.py"
        spec = importlib.util.spec_from_file_location("migrate_cli", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_verify_command_fails_when_tracking_missing(self):
        cli = self._load_cli()
        conn = FakeConnection(table_exists=False)
        self.assertEqual(cli._cmd_verify(conn), 1)

    def test_status_command_lists_pending_without_raising(self):
        cli = self._load_cli()
        conn = FakeConnection(table_exists=False)
        self.assertEqual(cli._cmd_status(conn), 0)

    def test_baseline_command(self):
        cli = self._load_cli()
        conn = FakeConnection()
        fake_settings = Mock(DATABASE_NAME="netshield_migration_test")
        with patch.object(cli, "settings", fake_settings):
            self.assertEqual(
                cli._cmd_baseline(
                    conn, "001b", expect_database="netshield_migration_test"
                ),
                0,
            )
        self.assertEqual(set(conn.applied), {"001", "001b"})


class DatabaseGuardTests(CliSmokeTests):
    """--expect-database guard: mismatch/missing must abort before any
    connection or runner call, and must never print credentials."""

    SENTINEL_PASSWORD = "sentinel-secret-password-98765"

    def _fake_settings(self, database_name):
        return Mock(
            DATABASE_NAME=database_name,
            DATABASE_PASSWORD=self.SENTINEL_PASSWORD,
            DATABASE_USER="sentinel-user",
        )

    def _run_capturing(self, func):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            result = func()
        return result, stdout.getvalue(), stderr.getvalue()

    def test_matching_name_allows_apply(self):
        cli = self._load_cli()
        conn = FakeConnection()
        with patch.object(
            cli, "settings", self._fake_settings("netshield_migration_test")
        ), patch.object(
            cli.migration_runner, "apply_pending", return_value=["001"]
        ) as apply_pending:
            rc, out, err = self._run_capturing(
                lambda: cli._cmd_apply(
                    conn, expect_database="netshield_migration_test"
                )
            )
        self.assertEqual(rc, 0)
        apply_pending.assert_called_once_with(conn)
        self.assertNotIn(self.SENTINEL_PASSWORD, out + err)

    def test_mismatch_refuses_apply_before_runner(self):
        cli = self._load_cli()
        conn = FakeConnection()
        with patch.object(
            cli, "settings", self._fake_settings("netshield")
        ), patch.object(cli.migration_runner, "apply_pending") as apply_pending:
            rc, out, err = self._run_capturing(
                lambda: cli._cmd_apply(
                    conn, expect_database="netshield_migration_test"
                )
            )
        self.assertEqual(rc, 1)
        apply_pending.assert_not_called()
        self.assertIn("netshield_migration_test", err)
        self.assertIn("netshield", err)
        self.assertNotIn(self.SENTINEL_PASSWORD, out + err)
        self.assertNotIn("sentinel-user", out + err)

    def test_missing_expect_database_refused_for_apply_and_baseline(self):
        cli = self._load_cli()
        conn = FakeConnection()
        with patch.object(
            cli, "settings", self._fake_settings("netshield_migration_test")
        ), patch.object(cli.migration_runner, "apply_pending") as apply_pending, \
                patch.object(cli.migration_runner, "baseline") as baseline:
            rc_apply, _, err_apply = self._run_capturing(
                lambda: cli._cmd_apply(conn)
            )
            rc_base, _, err_base = self._run_capturing(
                lambda: cli._cmd_baseline(conn, "008")
            )
        self.assertEqual(rc_apply, 1)
        self.assertEqual(rc_base, 1)
        apply_pending.assert_not_called()
        baseline.assert_not_called()
        self.assertIn("--expect-database is required", err_apply)
        self.assertIn("--expect-database is required", err_base)

    def test_main_mismatch_aborts_before_init_pool(self):
        cli = self._load_cli()
        with patch.object(
            cli, "settings", self._fake_settings("netshield")
        ), patch.object(cli, "init_pool") as init_pool, \
                patch.object(cli, "get_connection") as get_connection:
            rc, out, err = self._run_capturing(
                lambda: cli.main(
                    ["apply", "--expect-database", "netshield_migration_test"]
                )
            )
        self.assertEqual(rc, 1)
        init_pool.assert_not_called()
        get_connection.assert_not_called()
        self.assertIn("netshield_migration_test", err)
        self.assertIn("netshield", err)
        self.assertNotIn(self.SENTINEL_PASSWORD, out + err)

    def test_main_baseline_mismatch_aborts_before_init_pool(self):
        cli = self._load_cli()
        with patch.object(
            cli, "settings", self._fake_settings("netshield")
        ), patch.object(cli, "init_pool") as init_pool, \
                patch.object(cli, "get_connection") as get_connection:
            rc, _, _ = self._run_capturing(
                lambda: cli.main(
                    ["baseline", "008",
                     "--expect-database", "netshield_migration_test"]
                )
            )
        self.assertEqual(rc, 1)
        init_pool.assert_not_called()
        get_connection.assert_not_called()

    def test_main_missing_expect_database_argument_exits_before_pool(self):
        cli = self._load_cli()
        with patch.object(cli, "init_pool") as init_pool:
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    cli.main(["apply"])
        self.assertEqual(ctx.exception.code, 2)
        init_pool.assert_not_called()

    def test_main_correct_name_proceeds_to_apply(self):
        cli = self._load_cli()
        conn = FakeConnection()
        with patch.object(
            cli, "settings",
            self._fake_settings("netshield_migration_test"),
        ), patch.object(cli, "init_pool") as init_pool, \
                patch.object(cli, "get_connection", return_value=conn), \
                patch.object(cli, "put_connection"), \
                patch.object(cli, "close_pool"), \
                patch.object(
                    cli.migration_runner, "apply_pending", return_value=[]
                ):
            rc, out, err = self._run_capturing(
                lambda: cli.main(
                    ["apply", "--expect-database", "netshield_migration_test"]
                )
            )
        self.assertEqual(rc, 0)
        init_pool.assert_called_once_with()
        self.assertNotIn(self.SENTINEL_PASSWORD, out + err)

    def test_verify_needs_no_guard_and_keeps_existing_behavior(self):
        cli = self._load_cli()
        conn = FakeConnection(table_exists=False)
        with patch.object(cli, "init_pool") as init_pool, \
                patch.object(cli, "get_connection", return_value=conn), \
                patch.object(cli, "put_connection"), \
                patch.object(cli, "close_pool"):
            rc, _, _ = self._run_capturing(lambda: cli.main(["verify"]))
        self.assertEqual(rc, 1)  # verification still fails as before
        init_pool.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
