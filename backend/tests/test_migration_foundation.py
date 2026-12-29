"""Static checks for the migration foundation (Step 2B).

These tests read migration SQL and documentation as text. They do NOT
connect to PostgreSQL and do NOT prove that migrations apply successfully
against a live database; that requires a separate integration test run
against a disposable PostgreSQL instance.
"""

import re
import unittest
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
MIGRATIONS_DIR = BACKEND_ROOT / "migrations"

BASE_MIGRATION = MIGRATIONS_DIR / "001b_network_packets_base.sql"
INIT_MIGRATION = MIGRATIONS_DIR / "001_init.sql"

# Columns of public.network_packets that exist before migration 002 runs:
# the base migration (these) plus what 002 and 004 add afterwards.
BASE_COLUMNS = {
    "id",
    "packet_timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "packet_size",
}
COLUMNS_ADDED_BY_002 = {
    "capture_id",
    "frame_number",
    "protocol_confirmed",
    "protocol_confidence",
    "traffic_direction",
    "import_key",
}
COLUMNS_ADDED_BY_004 = {"capture_source"}
ALL_PACKET_COLUMNS = BASE_COLUMNS | COLUMNS_ADDED_BY_002 | COLUMNS_ADDED_BY_004

EXPECTED_MIGRATION_ORDER = [
    "001_init.sql",
    "001b_network_packets_base.sql",
    "002_packet_analysis.sql",
    "003_module2_permissions.sql",
    "004_live_capture.sql",
    "005_network_alerts.sql",
    "006_security_clearance.sql",
    "007_suspicious_activity_reports.sql",
    "008_module5_alert_management.sql",
    "009_module5_prediction_alerts.sql",
    "010_module5_incident_management.sql",
    "011_module5_notifications.sql",
    "012_module5_per_capture_evaluator_cursor.sql",
]

MODULE1_PERMISSIONS = {
    "dashboard.view",
    "profile.manage",
    "users.view",
    "users.create",
    "users.update",
    "users.activate",
    "users.assign_roles",
    "roles.view",
    "roles.manage",
    "teams.view",
    "teams.create",
    "teams.update",
    "teams.delete",
    "teams.manage_members",
    "audit.view",
}

# Permissions introduced by later migrations; a rerun of 001 must not
# grant any of these to the administrator dynamically.
LATER_PERMISSIONS = {
    "network.view",
    "network.analyze",
    "reports.generate",
    "alerts.view",
    "alerts.manage",
    "security.clearance.manage",
    "anomaly.reports.submit",
    "anomaly.reports.view",
    "anomaly.reports.review",
    "anomaly.reports.oversight",
    "incidents.view",
    "incidents.manage",
}


def read_migration(name):
    return (MIGRATIONS_DIR / name).read_text(encoding="utf-8")


def insert_columns(sql):
    """Column names listed in INSERT INTO public.network_packets (...)."""
    match = re.search(
        r"INSERT INTO\s+(?:public\.)?network_packets\s*\(([^)]*)\)",
        sql,
        re.IGNORECASE | re.DOTALL,
    )
    if not match:
        return set()
    return {
        column.strip().lower()
        for column in match.group(1).split(",")
        if column.strip()
    }


class NetworkPacketsBaseMigrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = BASE_MIGRATION.read_text(encoding="utf-8")
        cls.normalized = " ".join(cls.sql.lower().split())

    def test_base_migration_creates_network_packets_table(self):
        self.assertIn(
            "create table if not exists public.network_packets",
            self.normalized,
        )
        self.assertIn("begin;", self.normalized)
        self.assertIn("commit;", self.normalized)

    def test_base_migration_defines_required_columns_and_types(self):
        expected = {
            "id": "bigint generated always as identity primary key",
            "packet_timestamp": "timestamptz",
            "source_ip": "varchar(45)",
            "destination_ip": "varchar(45)",
            "source_port": "integer",
            "destination_port": "integer",
            "protocol": "varchar(50)",
            "packet_size": "integer",
        }
        for column, definition in expected.items():
            with self.subTest(column=column):
                self.assertRegex(
                    self.normalized,
                    rf"\b{column}\s+{re.escape(definition)}(?=[\s,);]|$)",
                )

    def test_base_migration_defines_no_later_columns(self):
        # Columns added by 002/004 must come from those migrations so the
        # chain remains: 001 -> 001b -> 002 -> ... -> 004 -> ... -> 008.
        for column in COLUMNS_ADDED_BY_002 | COLUMNS_ADDED_BY_004:
            with self.subTest(column=column):
                self.assertNotRegex(
                    self.normalized,
                    rf"^\s*{column}\s+(bigint|integer|varchar|boolean|text|timestamptz)",
                )

    def test_every_backend_insert_targets_known_columns(self):
        insert_sites = [
            BACKEND_ROOT / "scripts" / "import_packets.py",
            BACKEND_ROOT / "app" / "services" / "capture_service.py",
            BACKEND_ROOT / "scripts" / "verify_stage4_alerts.py",
        ]
        for path in insert_sites:
            with self.subTest(path=path.name):
                columns = insert_columns(path.read_text(encoding="utf-8"))
                self.assertTrue(columns, f"no INSERT columns found in {path}")
                self.assertLessEqual(columns, ALL_PACKET_COLUMNS)
                # At least the pre-002 payload columns are inserted by all
                # sites and must be defined by the base migration itself.
                self.assertLessEqual(
                    columns & (ALL_PACKET_COLUMNS - COLUMNS_ADDED_BY_002 - COLUMNS_ADDED_BY_004),
                    BASE_COLUMNS,
                )

    def test_migration_002_references_only_known_columns(self):
        sql = read_migration("002_packet_analysis.sql")
        for column in (
            "id",
            "packet_timestamp",
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "protocol",
            "packet_size",
        ):
            with self.subTest(column=column):
                self.assertIn(column, sql)
                self.assertIn(column, BASE_COLUMNS)

    def test_migration_008_indexes_base_and_002_columns(self):
        sql = " ".join(
            read_migration("008_module5_alert_management.sql").lower().split()
        )
        self.assertIn(
            "on public.network_packets (capture_id, id)", sql
        )
        self.assertIn("capture_id", COLUMNS_ADDED_BY_002)
        self.assertIn("id", BASE_COLUMNS)


class AdministratorGrantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = INIT_MIGRATION.read_text(encoding="utf-8")
        cls.normalized = " ".join(cls.sql.lower().split())

    def test_administrator_grant_is_not_a_cross_join(self):
        self.assertNotIn("cross join", self.normalized)

    def test_administrator_grant_lists_module1_permissions_explicitly(self):
        # Restrict attention to the administrator INSERT block, which ends
        # at the security-analyst comment that follows it.
        block = self.normalized.split(
            "-- security analyst:", 1
        )[0].split("insert into role_permissions", 1)[-1]
        for permission in MODULE1_PERMISSIONS:
            with self.subTest(permission=permission):
                self.assertIn(f"'{permission}'", block)

    def test_administrator_grant_excludes_later_permissions(self):
        block = self.normalized.split(
            "-- security analyst:", 1
        )[0].split("insert into role_permissions", 1)[-1]
        for permission in LATER_PERMISSIONS:
            with self.subTest(permission=permission):
                self.assertNotIn(f"'{permission}'", block)

    def test_module1_seed_data_is_preserved(self):
        for permission in MODULE1_PERMISSIONS:
            with self.subTest(permission=permission):
                self.assertIn(f"('{permission}'", self.sql)
        for role in ("administrator", "security_analyst", "team_lead"):
            with self.subTest(role=role):
                self.assertIn(f"('{role}'", self.sql)


class LaterMigrationGrantTests(unittest.TestCase):
    """Later migrations keep their deliberate, restricted grants."""

    def test_module2_and_alert_grants_remain(self):
        sql003 = read_migration("003_module2_permissions.sql")
        self.assertIn("'network.view'", sql003)
        self.assertIn("'reports.generate'", sql003)

        sql005 = read_migration("005_network_alerts.sql")
        self.assertIn("'alerts.view'", sql005)
        self.assertIn("'alerts.manage'", sql005)

    def test_clearance_and_report_grants_remain(self):
        sql006 = read_migration("006_security_clearance.sql")
        self.assertIn("'security.clearance.manage'", sql006)
        self.assertIn("r.role_name = 'administrator'", sql006)

        sql007 = read_migration("007_suspicious_activity_reports.sql")
        self.assertIn("'anomaly.reports.submit'", sql007)
        self.assertIn("r.role_name = 'security_analyst'", sql007)
        self.assertIn("r.role_name = 'team_lead'", sql007)
        self.assertIn("r.role_name = 'administrator'", sql007)

    def test_module5_incident_grants_remain_restricted(self):
        sql008 = read_migration("008_module5_alert_management.sql")
        self.assertIn("'incidents.view'", sql008)
        self.assertIn("'incidents.manage'", sql008)
        self.assertIn(
            "WHERE r.role_name IN ('administrator', 'team_lead')",
            " ".join(sql008.split()),
        )


class MigrationOrderDocumentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    def test_readme_lists_migrations_in_execution_order(self):
        positions = []
        for name in EXPECTED_MIGRATION_ORDER:
            with self.subTest(migration=name):
                self.assertIn(f"`{name}`", self.readme)
            positions.append(self.readme.index(f"`{name}`"))
        self.assertEqual(positions, sorted(positions))

    def test_readme_documents_base_migration_dependency(self):
        self.assertIn("001b_network_packets_base.sql", self.readme)
        self.assertIn("before** `002_packet_analysis.sql`", self.readme)
        self.assertIn("004_live_capture.sql", self.readme)
        self.assertIn("migrate.py baseline", self.readme)
        self.assertIn("never runs migrations", self.readme.lower())

    def test_no_stale_readme_migration_path_remains(self):
        self.assertNotIn(r"NetShield AI\backend\migrations", self.readme)

    def test_all_expected_migration_files_exist(self):
        for name in EXPECTED_MIGRATION_ORDER:
            with self.subTest(migration=name):
                self.assertTrue((MIGRATIONS_DIR / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
