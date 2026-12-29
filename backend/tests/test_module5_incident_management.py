import unittest
from pathlib import Path
from unittest.mock import patch

import psycopg2
from fastapi import HTTPException
from pydantic import ValidationError

from app.dependencies import CurrentUser
from app.models.schemas import IncidentCreate, IncidentStatusUpdate
from app.repositories import incident_management_repo
from app.routers.alert_management import (
    INCIDENT_MANAGE,
    INCIDENT_VIEW,
    incidents as list_incidents_route,
)
from app.services import incident_management_service


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "010_module5_incident_management.sql"
)

APPROVED_GATES = {
    "model_validation_approved": True,
    "risk_threshold_approved": True,
    "operational_enabled": True,
}


def make_user(roles, permissions=()):
    return CurrentUser(
        id=7,
        username="reviewer",
        email="reviewer@example.test",
        full_name="Incident Reviewer",
        status="active",
        roles=list(roles),
        permissions=set(permissions),
    )


class IncidentFakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.result = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params=None):
        normalized = " ".join(query.split())
        self.connection.queries.append(normalized)
        if self.connection.gate_error:
            raise self.connection.gate_error
        if "FROM module5_operational_gates" in normalized:
            self.result = self.connection.gates
        elif "FROM incidents i JOIN prediction_alerts a" in normalized and "FOR SHARE OF i, a" in normalized:
            self.result = (
                {
                    "capture_source": self.connection.alert["capture_source"],
                    "alert_mode": self.connection.alert["alert_mode"],
                }
                if self.connection.incident
                else None
            )
        elif "FROM notification_preferences" in normalized:
            self.result = []
        elif "FROM prediction_alerts" in normalized and "FOR UPDATE" in normalized:
            self.result = self.connection.alert
        elif "SELECT id FROM incidents WHERE alert_id" in normalized:
            self.result = (
                {"id": self.connection.incident_id}
                if self.connection.incident_id is not None
                else None
            )
        elif "INSERT INTO incidents" in normalized:
            self.connection.incident_id = 11
            self.connection.incident = {
                "id": 11,
                "alert_id": params[0],
                "reason": params[1],
                "purpose": params[2],
                "created_by": params[3],
                "status": "Open",
                "history": [],
                "notes": [],
            }
            self.result = {"id": 11}
        elif "INSERT INTO incident_status_history" in normalized:
            if "VALUES (%s, NULL, 'Open', %s)" in normalized:
                history = {
                    "previous_status": None,
                    "new_status": "Open",
                    "changed_by_user_id": params[1],
                }
            else:
                history = {
                    "previous_status": params[1],
                    "new_status": params[2],
                    "changed_by_user_id": params[3],
                }
            self.connection.incident.setdefault("history", []).append(history)
            self.result = None
        elif "SELECT status FROM incidents WHERE id" in normalized:
            self.result = (
                {"status": self.connection.incident["status"]}
                if self.connection.incident
                else None
            )
        elif "SELECT id FROM incidents WHERE id" in normalized:
            self.result = (
                {"id": self.connection.incident_id}
                if self.connection.incident
                else None
            )
        elif "UPDATE incidents" in normalized:
            self.connection.incident["status"] = params[0]
            self.connection.incident["closed_at"] = (
                "now" if params[1] == "Closed" else None
            )
            self.result = None
        elif "INSERT INTO incident_investigation_notes" in normalized:
            note = {
                "id": len(self.connection.incident["notes"]) + 1,
                "note": params[2],
                "author_user_id": params[1],
                "created_at": "now",
            }
            self.connection.incident["notes"].append(note)
            self.result = note
        elif "WHERE i.id =" in normalized:
            self.result = self.connection.incident
        elif "FROM incident_status_history" in normalized:
            self.result = self.connection.incident.get("history", [])
        elif "FROM incident_investigation_notes" in normalized:
            self.result = self.connection.incident.get("notes", [])
        elif "SELECT COUNT(*) AS total FROM incidents" in normalized:
            self.result = {"total": int(self.connection.incident is not None)}
        elif "FROM incidents i" in normalized:
            self.result = [self.connection.incident] if self.connection.incident else []
        else:
            raise AssertionError(f"Unexpected SQL: {normalized}")

    def fetchone(self):
        return self.result

    def fetchall(self):
        return self.result


class IncidentFakeConnection:
    def __init__(
        self,
        gates=None,
        alert=None,
        gate_error=None,
    ):
        self.gates = APPROVED_GATES if gates is None else gates
        self.alert = alert or {
            "id": 4,
            "capture_source": "live_capture",
            "alert_mode": "operational",
        }
        self.gate_error = gate_error
        self.queries = []
        self.incident_id = None
        self.incident = None

    def cursor(self):
        return IncidentFakeCursor(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class Module5IncidentAuthorizationTests(unittest.TestCase):
    def test_only_administrator_and_team_lead_roles_can_view_or_manage(self):
        admin = make_user(["administrator"])
        lead_viewer = make_user(["team_lead"], ["incidents.view"])
        lead_manager = make_user(["team_lead"], ["incidents.manage"])
        self.assertIs(INCIDENT_VIEW(admin), admin)
        self.assertIs(INCIDENT_MANAGE(admin), admin)
        self.assertIs(INCIDENT_VIEW(lead_viewer), lead_viewer)
        self.assertIs(INCIDENT_MANAGE(lead_manager), lead_manager)

    def test_security_analyst_receives_403_even_with_incident_permissions(self):
        analyst = make_user(
            ["security_analyst"],
            ["incidents.view", "incidents.manage"],
        )
        for guard in (INCIDENT_VIEW, INCIDENT_MANAGE):
            with self.subTest(guard=guard), self.assertRaises(HTTPException) as raised:
                guard(analyst)
            self.assertEqual(raised.exception.status_code, 403)

    def test_team_lead_requires_incident_specific_permission(self):
        with self.assertRaises(HTTPException) as raised:
            INCIDENT_MANAGE(make_user(["team_lead"], ["alerts.manage"]))
        self.assertEqual(raised.exception.status_code, 403)


class Module5IncidentServiceTests(unittest.TestCase):
    def test_incident_creation_from_operational_live_alert(self):
        conn = IncidentFakeConnection()
        result = incident_management_service.create_incident(
            conn,
            4,
            IncidentCreate(reason="Review suspicious flow", purpose="Investigate source"),
            make_user(["team_lead"], ["incidents.manage"]),
        )
        self.assertTrue(result["created"])
        self.assertEqual(result["incident"]["status"], "Open")
        self.assertEqual(result["incident"]["reason"], "Review suspicious flow")
        self.assertEqual(result["incident"]["purpose"], "Investigate source")
        self.assertEqual(result["incident"]["history"][0]["new_status"], "Open")
        self.assertTrue(any("FOR SHARE" in query for query in conn.queries))

    def test_prediction_only_alert_is_rejected_without_incident(self):
        conn = IncidentFakeConnection(
            alert={
                "id": 4,
                "capture_source": "live_capture",
                "alert_mode": "prediction_only",
            }
        )
        with self.assertRaises(HTTPException) as raised:
            incident_management_service.create_incident(
                conn,
                4,
                IncidentCreate(reason="Investigate", purpose="Review"),
                make_user(["administrator"]),
            )
        self.assertEqual(raised.exception.status_code, 409)
        self.assertIsNone(conn.incident)
        self.assertFalse(any("INSERT INTO incidents" in query for query in conn.queries))

    def test_all_three_approval_gates_are_required(self):
        gate_names = tuple(APPROVED_GATES)
        for disabled_gate in gate_names:
            gates = dict(APPROVED_GATES)
            gates[disabled_gate] = False
            conn = IncidentFakeConnection(gates=gates)
            with self.subTest(gate=disabled_gate), self.assertRaises(HTTPException) as raised:
                incident_management_service.create_incident(
                    conn,
                    4,
                    IncidentCreate(reason="Investigate", purpose="Review"),
                    make_user(["administrator"]),
                )
            self.assertEqual(raised.exception.status_code, 409)
            self.assertIsNone(conn.incident)

    def test_missing_gate_row_fails_closed(self):
        conn = IncidentFakeConnection(gates=None)
        conn.gates = None
        with self.assertRaises(HTTPException) as raised:
            incident_management_service.list_incidents(conn, 50, 0)
        self.assertEqual(raised.exception.status_code, 503)

    def test_database_failure_fails_closed_at_route(self):
        conn = IncidentFakeConnection(gate_error=psycopg2.OperationalError("offline"))
        with self.assertRaises(HTTPException) as raised:
            list_incidents_route(
                user=make_user(["administrator"]),
                conn=conn,
                limit=50,
                offset=0,
            )
        self.assertEqual(raised.exception.status_code, 503)

    def test_create_retry_returns_existing_incident_without_duplicate(self):
        conn = IncidentFakeConnection()
        first = incident_management_service.create_incident(
            conn,
            4,
            IncidentCreate(reason="Investigate", purpose="Review"),
            make_user(["administrator"]),
        )
        second = incident_management_service.create_incident(
            conn,
            4,
            IncidentCreate(reason="Retry", purpose="Retry request"),
            make_user(["administrator"]),
        )
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(
            sum("INSERT INTO incidents" in query for query in conn.queries),
            1,
        )

    def test_status_transitions_and_note_history(self):
        conn = IncidentFakeConnection()
        created = incident_management_service.create_incident(
            conn,
            4,
            IncidentCreate(reason="Investigate", purpose="Review"),
            make_user(["administrator"]),
        )["incident"]
        for status_value in ("In Progress", "Closed", "Open"):
            result = incident_management_service.update_incident_status(
                conn,
                created["id"],
                status_value,
                make_user(["team_lead"], ["incidents.manage"]),
            )
            self.assertEqual(result["status"], status_value)
        note_result = incident_management_service.add_investigation_note(
            conn,
            created["id"],
            "Validated source provenance",
            make_user(["team_lead"], ["incidents.manage"]),
        )
        self.assertEqual(note_result["incident"]["notes"][0]["note"], "Validated source provenance")
        self.assertEqual(
            [entry["new_status"] for entry in note_result["incident"]["history"]],
            ["Open", "In Progress", "Closed", "Open"],
        )


class Module5IncidentSchemaAndMigrationTests(unittest.TestCase):
    def test_incident_reason_and_purpose_must_be_nonempty(self):
        valid = IncidentCreate(reason="  Investigate  ", purpose="  Review source  ")
        self.assertEqual(valid.reason, "Investigate")
        self.assertEqual(valid.purpose, "Review source")
        with self.assertRaises(ValidationError):
            IncidentCreate(reason=" ", purpose="Review")

    def test_incident_status_schema_rejects_non_supported_statuses(self):
        for status_value in ("Open", "In Progress", "Closed"):
            self.assertEqual(IncidentStatusUpdate(status=status_value).status, status_value)
        with self.assertRaises(ValidationError):
            IncidentStatusUpdate(status="Resolved")

    def test_stage4_migration_backfills_before_constraints_and_records_history(self):
        migration = " ".join(MIGRATION_PATH.read_text(encoding="utf-8").lower().split())
        for column in ("reason", "purpose", "created_by"):
            self.assertIn(f"add column if not exists {column}", migration)
        self.assertLess(
            migration.index("update incidents i set reason"),
            migration.index("alter column reason set not null"),
        )
        self.assertLess(
            migration.index("update incidents i set purpose"),
            migration.index("alter column purpose set not null"),
        )
        self.assertIn("create table if not exists incident_status_history", migration)
        self.assertIn("new_status in ('open', 'in progress', 'closed')", migration)
        self.assertIn("idx_incident_status_history_incident_changed", migration)
        self.assertIn("idx_incident_status_history_initial_unique", migration)
        self.assertIn("insert into incident_status_history", migration)


if __name__ == "__main__":
    unittest.main()
