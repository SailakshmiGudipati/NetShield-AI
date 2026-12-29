import unittest
from pathlib import Path
from unittest.mock import patch

import psycopg2
from fastapi import HTTPException
from pydantic import ValidationError

from app.dependencies import CurrentUser
from app.models.schemas import (
    IncidentStatusUpdate,
    InvestigationNoteCreate,
    NotificationPreferencesUpdate,
)
from app.routers.alert_management import (
    alert_management_status,
    get_gate_db,
    require_incident_permission,
)
from app.services import alert_management_service


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "008_module5_alert_management.sql"
)


def make_user(roles, permissions=()):
    return CurrentUser(
        id=1,
        username="test-user",
        email="test@example.test",
        full_name="Test User",
        status="active",
        roles=list(roles),
        permissions=set(permissions),
    )


class Module5MigrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.migration = MIGRATION_PATH.read_text(encoding="utf-8")

    def test_migration_creates_all_stage_one_tables(self):
        for table in (
            "prediction_alerts",
            "incidents",
            "incident_investigation_notes",
            "notification_preferences",
            "notification_outbox",
            "alert_evaluator_state",
            "module5_operational_gates",
        ):
            with self.subTest(table=table):
                self.assertIn(f"CREATE TABLE IF NOT EXISTS {table}", self.migration)

    def test_migration_does_not_alter_or_drop_existing_objects(self):
        self.assertNotIn("ALTER TABLE", self.migration.upper())
        self.assertNotIn("DROP TABLE", self.migration.upper())
        self.assertNotIn("DROP PERMISSION", self.migration.upper())

    def test_incident_status_constraint_has_exactly_three_values(self):
        self.assertIn(
            "CHECK (status IN ('Open', 'In Progress', 'Closed'))",
            self.migration,
        )
        self.assertNotIn("'Completed'", self.migration)

    def test_migration_enforces_unique_incident_and_notification_records(self):
        self.assertIn("alert_id BIGINT NOT NULL UNIQUE", self.migration)
        self.assertIn(
            "UNIQUE (alert_id, recipient_user_id, channel)",
            self.migration,
        )
        self.assertIn("idempotency_key VARCHAR(200) NOT NULL UNIQUE", self.migration)
        self.assertIn("UNIQUE (capture_id, flow_id)", self.migration)

    def test_permissions_are_granted_only_to_administrator_and_team_lead(self):
        self.assertIn("'incidents.view'", self.migration)
        self.assertIn("'incidents.manage'", self.migration)
        permission_grants = self.migration.split(
            "CREATE TABLE IF NOT EXISTS prediction_alerts", 1
        )[0]
        self.assertIn(
            "WHERE r.role_name IN ('administrator', 'team_lead')",
            permission_grants,
        )
        self.assertNotIn("'security_analyst'", permission_grants)

    def test_operational_gates_default_disabled_and_require_approvals(self):
        self.assertIn("model_validation_approved BOOLEAN NOT NULL DEFAULT FALSE", self.migration)
        self.assertIn("risk_threshold_approved BOOLEAN NOT NULL DEFAULT FALSE", self.migration)
        self.assertIn("operational_enabled BOOLEAN NOT NULL DEFAULT FALSE", self.migration)
        self.assertIn(
            "NOT operational_enabled\n"
            "        OR (model_validation_approved AND risk_threshold_approved)",
            self.migration,
        )
        self.assertIn("VALUES (1, FALSE, FALSE, FALSE)", self.migration)


class Module5SchemaTests(unittest.TestCase):
    def test_incident_status_accepts_only_the_three_supported_values(self):
        for value in ("Open", "In Progress", "Closed"):
            with self.subTest(value=value):
                self.assertEqual(IncidentStatusUpdate(status=value).status, value)
        for value in ("Completed", "open", "Resolved"):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    IncidentStatusUpdate(status=value)

    def test_investigation_note_is_trimmed_and_must_not_be_blank(self):
        self.assertEqual(
            InvestigationNoteCreate(note="  Review the flow  ").note,
            "Review the flow",
        )
        with self.assertRaises(ValidationError):
            InvestigationNoteCreate(note="   ")

    def test_notification_preferences_require_strict_boolean_values(self):
        result = NotificationPreferencesUpdate(email_enabled=True, sms_enabled=False)
        self.assertTrue(result.email_enabled)
        self.assertFalse(result.sms_enabled)
        with self.assertRaises(ValidationError):
            NotificationPreferencesUpdate(email_enabled="yes", sms_enabled=False)


class Module5AuthorizationTests(unittest.TestCase):
    def test_administrator_and_team_lead_can_pass_incident_permission_guard(self):
        guard = require_incident_permission("incidents.manage")
        users = (
            make_user(["administrator"]),
            make_user(["team_lead"], ["incidents.manage"]),
        )
        for user in users:
            with self.subTest(roles=user.roles):
                self.assertIs(guard(user), user)

    def test_security_analyst_is_denied_even_if_permission_is_present(self):
        guard = require_incident_permission("incidents.manage")
        analyst = make_user(
            ["security_analyst"],
            ["incidents.view", "incidents.manage"],
        )
        with self.assertRaises(HTTPException) as raised:
            guard(analyst)
        self.assertEqual(raised.exception.status_code, 403)

    def test_security_analyst_with_team_lead_role_is_still_denied(self):
        guard = require_incident_permission("incidents.view")
        mixed_role_user = make_user(
            ["security_analyst", "team_lead"],
            ["incidents.view"],
        )
        with self.assertRaises(HTTPException) as raised:
            guard(mixed_role_user)
        self.assertEqual(raised.exception.status_code, 403)

    def test_team_lead_requires_the_specific_incident_permission(self):
        guard = require_incident_permission("incidents.manage")
        with self.assertRaises(HTTPException) as raised:
            guard(make_user(["team_lead"], ["incidents.view"]))
        self.assertEqual(raised.exception.status_code, 403)


class Module5OperationalStatusTests(unittest.TestCase):
    def make_connection(self, row=None, execute_error=None):
        class Cursor:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def execute(self, query):
                if execute_error:
                    raise execute_error

            def fetchone(self):
                return row

        class Connection:
            def cursor(self):
                return Cursor()

        return Connection()

    def test_operational_status_reports_all_gates_disabled_by_default(self):
        row = {
            "model_validation_approved": False,
            "risk_threshold_approved": False,
            "operational_enabled": False,
        }
        result = alert_management_service.get_operational_status(
            self.make_connection(row=row)
        )

        self.assertEqual(result["state"], "available")
        self.assertIsNone(result["reason"])
        self.assertEqual(
            result["gates"],
            {
                "model_validation_approval": False,
                "risk_threshold_approval": False,
                "explicit_operational_enablement": False,
            },
        )
        self.assertFalse(result["operational_alert_generation_enabled"])

    def test_missing_singleton_row_reports_all_gates_false(self):
        result = alert_management_service.get_operational_status(
            self.make_connection(row=None)
        )

        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(result["reason"], "gate_state_missing")
        self.assertTrue(all(value is False for value in result["gates"].values()))
        self.assertFalse(result["operational_alert_generation_enabled"])

    def test_missing_gate_configuration_reports_unavailable_and_disabled(self):
        connection = self.make_connection(
            execute_error=psycopg2.errors.UndefinedTable(
                'relation "module5_operational_gates" does not exist'
            )
        )
        result = alert_management_service.get_operational_status(connection)

        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(result["reason"], "gate_configuration_unavailable")
        self.assertTrue(all(value is False for value in result["gates"].values()))
        self.assertFalse(result["operational_alert_generation_enabled"])

    def test_missing_gate_value_reports_unavailable_and_disabled(self):
        row = {
            "model_validation_approved": None,
            "risk_threshold_approved": False,
            "operational_enabled": False,
        }
        result = alert_management_service.get_operational_status(
            self.make_connection(row=row)
        )

        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(result["reason"], "gate_state_incomplete")
        self.assertTrue(all(value is False for value in result["gates"].values()))
        self.assertFalse(result["operational_alert_generation_enabled"])

    def test_database_retrieval_failure_is_reported_as_unavailable(self):
        connection = self.make_connection(
            execute_error=psycopg2.OperationalError("database unavailable")
        )
        result = alert_management_service.get_operational_status(connection)

        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(result["reason"], "database_unavailable")
        self.assertTrue(all(value is False for value in result["gates"].values()))
        self.assertFalse(result["operational_alert_generation_enabled"])

    def test_connection_acquisition_failure_is_not_reported_as_valid_disabled_state(self):
        with patch(
            "app.routers.alert_management.database.get_connection",
            side_effect=psycopg2.OperationalError("database unavailable"),
        ):
            connection_dependency = get_gate_db()
            conn = next(connection_dependency)
            with self.assertRaises(StopIteration):
                next(connection_dependency)

        result = alert_management_service.get_operational_status(conn)
        self.assertEqual(result["state"], "unavailable")
        self.assertEqual(result["reason"], "database_unavailable")
        self.assertFalse(result["operational_alert_generation_enabled"])

    def test_status_endpoint_reports_the_three_disabled_gates(self):
        row = {
            "model_validation_approved": False,
            "risk_threshold_approved": False,
            "operational_enabled": False,
        }
        result = alert_management_status(
            user=make_user(["security_analyst"], ["network.view"]),
            conn=self.make_connection(row=row),
        )

        self.assertEqual(result["state"], "available")
        self.assertEqual(
            result["gates"],
            {
                "model_validation_approval": False,
                "risk_threshold_approval": False,
                "explicit_operational_enablement": False,
            },
        )
        self.assertFalse(result["operational_alert_generation_enabled"])

    def test_operational_status_stays_disabled_until_every_gate_is_true(self):
        row = {
            "model_validation_approved": True,
            "risk_threshold_approved": True,
            "operational_enabled": False,
        }
        result = alert_management_service.get_operational_status(
            self.make_connection(row=row)
        )

        self.assertFalse(result["operational_alert_generation_enabled"])


if __name__ == "__main__":
    unittest.main()
