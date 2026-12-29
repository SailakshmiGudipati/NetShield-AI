import unittest

import psycopg2
from fastapi import HTTPException

from app.dependencies import CurrentUser
from app.routers.alert_management import (
    INCIDENT_VIEW,
    PREDICTION_ALERT_VIEW,
    incident_summary as incident_summary_route,
    kpi_summary as kpi_summary_route,
)


APPROVED_GATES = {
    "model_validation_approved": True,
    "risk_threshold_approved": True,
    "operational_enabled": True,
}


def make_user(user_id=25, roles=("security_analyst",), permissions=()):
    return CurrentUser(
        id=user_id,
        username=f"user-{user_id}",
        email=f"user-{user_id}@example.test",
        full_name=f"User {user_id}",
        status="active",
        roles=list(roles),
        permissions=set(permissions),
    )


class KpiSummaryCursor:
    def __init__(self, connection):
        self.connection = connection
        self.result = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params=None):
        normalized = " ".join(query.split())
        self.connection.queries.append((normalized, params))
        if self.connection.database_error:
            raise self.connection.database_error
        if "FROM module5_operational_gates" in normalized:
            self.result = self.connection.gates
        elif "AS deterministic_alerts" in normalized:
            self.result = self.connection.kpi_counts
        elif "COUNT(*) FILTER (WHERE status = 'Open')" in normalized:
            self.result = self.connection.incident_counts
        else:
            raise AssertionError(f"Unexpected SQL: {normalized}")

    def fetchone(self):
        return self.result


class KpiSummaryConnection:
    def __init__(
        self,
        kpi_counts=None,
        incident_counts=None,
        gates=None,
        database_error=None,
    ):
        self.kpi_counts = kpi_counts or {
            "deterministic_alerts": 14,
            "prediction_only_evidence": 8,
            "queued_notifications": 2,
        }
        self.incident_counts = incident_counts or {
            "open_incidents": 3,
            "in_progress_incidents": 2,
            "closed_incidents": 5,
        }
        self.gates = APPROVED_GATES if gates is None else gates
        self.database_error = database_error
        self.queries = []

    def cursor(self):
        return KpiSummaryCursor(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class Module5KpiSummaryTests(unittest.TestCase):
    def test_summary_returns_aggregates_without_merging_alert_sources(self):
        conn = KpiSummaryConnection()
        user = make_user(31, permissions=("alerts.view",))

        result = kpi_summary_route(user=user, conn=conn)

        self.assertEqual(result["deterministic_alerts"], 14)
        self.assertEqual(result["prediction_only_evidence"], 8)
        self.assertEqual(result["queued_notifications"], 2)
        query, params = conn.queries[0]
        self.assertIn("(SELECT COUNT(*) FROM network_alerts)", query)
        self.assertIn(
            "FROM prediction_alerts WHERE alert_mode = 'prediction_only'",
            query,
        )
        self.assertIn("recipient_user_id = %s AND status = 'queued'", query)
        self.assertEqual(params, (31,))

    def test_empty_database_counts_are_reported_as_real_zeros(self):
        conn = KpiSummaryConnection(
            kpi_counts={
                "deterministic_alerts": 0,
                "prediction_only_evidence": 0,
                "queued_notifications": 0,
            },
            incident_counts={
                "open_incidents": 0,
                "in_progress_incidents": 0,
                "closed_incidents": 0,
            },
        )
        user = make_user(31, roles=("administrator",))

        summary = kpi_summary_route(user=user, conn=conn)
        incidents = incident_summary_route(user=user, conn=conn)

        self.assertEqual(
            summary,
            {
                "deterministic_alerts": 0,
                "prediction_only_evidence": 0,
                "queued_notifications": 0,
            },
        )
        self.assertEqual(
            incidents,
            {
                "open_incidents": 0,
                "in_progress_incidents": 0,
                "closed_incidents": 0,
            },
        )

    def test_incident_summary_counts_each_supported_status_separately(self):
        conn = KpiSummaryConnection(
            incident_counts={
                "open_incidents": 7,
                "in_progress_incidents": 4,
                "closed_incidents": 9,
            }
        )
        user = make_user(roles=("team_lead",), permissions=("incidents.view",))

        result = incident_summary_route(user=user, conn=conn)

        self.assertEqual(result["open_incidents"], 7)
        self.assertEqual(result["in_progress_incidents"], 4)
        self.assertEqual(result["closed_incidents"], 9)
        self.assertIn("FOR SHARE", conn.queries[0][0])
        incident_query = conn.queries[1][0]
        self.assertIn("COUNT(*) FILTER (WHERE status = 'Open')", incident_query)
        self.assertIn(
            "COUNT(*) FILTER (WHERE status = 'In Progress')",
            incident_query,
        )
        self.assertIn("COUNT(*) FILTER (WHERE status = 'Closed')", incident_query)

    def test_alert_summary_requires_alert_view_permission(self):
        with self.assertRaises(HTTPException) as raised:
            PREDICTION_ALERT_VIEW(make_user(permissions=()))

        self.assertEqual(raised.exception.status_code, 403)

    def test_incident_summary_requires_incident_specific_authorization(self):
        analyst = make_user(
            roles=("security_analyst",),
            permissions=("incidents.view", "alerts.manage"),
        )
        with self.assertRaises(HTTPException) as raised:
            INCIDENT_VIEW(analyst)

        self.assertEqual(raised.exception.status_code, 403)

    def test_pending_incident_gates_make_counts_unavailable(self):
        gates = dict(APPROVED_GATES, operational_enabled=False)
        conn = KpiSummaryConnection(gates=gates)
        user = make_user(roles=("administrator",))

        with self.assertRaises(HTTPException) as raised:
            incident_summary_route(user=user, conn=conn)

        self.assertEqual(raised.exception.status_code, 409)
        self.assertFalse(any("FROM incidents" in query for query, _ in conn.queries))

    def test_missing_incident_gate_state_fails_closed(self):
        conn = KpiSummaryConnection(gates={})
        user = make_user(roles=("administrator",))

        with self.assertRaises(HTTPException) as raised:
            incident_summary_route(user=user, conn=conn)

        self.assertEqual(raised.exception.status_code, 503)
        self.assertFalse(any("FROM incidents" in query for query, _ in conn.queries))

    def test_incident_database_failure_does_not_return_zero_counts(self):
        conn = KpiSummaryConnection(
            database_error=psycopg2.OperationalError("database unavailable")
        )
        user = make_user(roles=("administrator",))

        with self.assertRaises(HTTPException) as raised:
            incident_summary_route(user=user, conn=conn)

        self.assertEqual(raised.exception.status_code, 503)

    def test_database_failure_does_not_return_zero_counts(self):
        conn = KpiSummaryConnection(
            database_error=psycopg2.OperationalError("database unavailable")
        )
        user = make_user(permissions=("alerts.view",))

        with self.assertRaises(HTTPException) as raised:
            kpi_summary_route(user=user, conn=conn)

        self.assertEqual(raised.exception.status_code, 503)

    def test_unavailable_database_does_not_return_zero_counts(self):
        user = make_user(permissions=("alerts.view",))

        with self.assertRaises(HTTPException) as raised:
            kpi_summary_route(user=user, conn=None)

        self.assertEqual(raised.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
