import unittest
from datetime import datetime, timezone

import psycopg2
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.dependencies import CurrentUser, get_current_user, get_db
from app.main import app
from app.routers.alert_management import get_gate_db


NOW = datetime(2026, 12, 11, 8, 30, tzinfo=timezone.utc)


def make_user(roles=("security_analyst",), permissions=("alerts.view",)):
    return CurrentUser(
        id=15,
        username="analyst",
        email="analyst@example.test",
        full_name="Security Analyst",
        status="active",
        roles=list(roles),
        permissions=set(permissions),
    )


def make_network_alert_row(alert_id=42, **overrides):
    row = {
        "id": alert_id,
        "rule_name": "High Packet Volume",
        "severity": "medium",
        "status": "acknowledged",
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "capture_source": "live_capture",
        "capture_id": "cap-live-42",
        "observed_count": 720,
        "threshold_value": 500,
        "window_seconds": 60,
        "explanation": "Source IP produced 720 packets in 60s. Not a confirmed attack.",
        "detected_at": NOW,
        "acknowledged_at": NOW,
        "acknowledged_by": 7,
        "resolved_at": None,
        "resolved_by": None,
    }
    row.update(overrides)
    return row


def make_prediction_alert_row(alert_id=84, **overrides):
    row = {
        "id": alert_id,
        "capture_id": "cap-live-84",
        "flow_id": "flow-84",
        "model_version": "rf-cicids2017-v1",
        "capture_source": "live_capture",
        "source_ip": "192.0.2.50",
        "destination_ip": "198.51.100.60",
        "source_port": 51234,
        "destination_port": 443,
        "protocol": 6,
        "attack_probability": 0.912345,
        "risk_score": 9.12,
        "predicted_class": "ATTACK",
        "priority": None,
        "priority_reason": "Pending threshold approval.",
        "threshold_policy_version": "pending-threshold-approval",
        "detected_at": NOW,
        "prediction_rationale": "Module 4 benchmark estimate. This is a prediction, not a confirmed threat.",
        "prioritization_status": "PENDING_THRESHOLD_APPROVAL",
        "alert_mode": "prediction_only",
        "created_at": NOW,
    }
    row.update(overrides)
    return row


class DetailCursor:
    def __init__(self, connection):
        self.connection = connection
        self.result = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, query, params=None):
        normalized = " ".join(query.split())
        self.connection.queries.append((normalized, params))
        if self.connection.error is not None:
            raise self.connection.error
        if "FROM module5_operational_gates" in normalized:
            self.result = dict(self.connection.gates)
            return
        if "FROM network_alerts WHERE id = %s" in normalized:
            alert_id = params[0]
            self.result = self.connection.network_alerts.get(alert_id)
            return
        if "FROM prediction_alerts WHERE id = %s" in normalized:
            alert_id = params[0]
            self.result = self.connection.prediction_alerts.get(alert_id)
            return
        raise AssertionError(f"Unexpected SQL: {normalized}")

    def fetchone(self):
        return self.result


class DetailConnection:
    def __init__(
        self,
        *,
        network_alerts=None,
        prediction_alerts=None,
        gates=None,
        error=None,
    ):
        self.network_alerts = dict(network_alerts or {})
        self.prediction_alerts = dict(prediction_alerts or {})
        self.gates = gates or {
            "model_validation_approved": False,
            "risk_threshold_approved": False,
            "operational_enabled": False,
        }
        self.error = error
        self.queries = []
        self.rollbacks = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def cursor(self):
        return DetailCursor(self)

    def rollback(self):
        self.rollbacks += 1


class AlertQueueDetailTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def test_module2_detail_retrieval_returns_alert_and_keeps_sources_separate(self):
        conn = DetailConnection(network_alerts={42: make_network_alert_row(42)})
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_db] = lambda: conn

        response = TestClient(app).get("/api/v1/network/alerts/42")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["id"], 42)
        self.assertEqual(body["rule_name"], "High Packet Volume")
        self.assertEqual(body["severity"], "medium")
        self.assertEqual(body["status"], "acknowledged")
        self.assertEqual(body["source_ip"], "192.0.2.10")
        self.assertEqual(body["destination_ip"], "198.51.100.20")
        self.assertEqual(body["capture_source"], "live_capture")
        self.assertEqual(body["capture_id"], "cap-live-42")
        self.assertEqual(body["observed_count"], 720)
        self.assertEqual(body["threshold_value"], 500)
        self.assertEqual(body["window_seconds"], 60)
        self.assertIn("Not a confirmed attack", body["explanation"])
        self.assertNotIn("prediction_rationale", body)
        self.assertNotIn("alert_mode", body)
        self.assertNotIn("attack_probability", body)
        self.assertEqual(len(conn.queries), 1)
        self.assertEqual(
            conn.queries[0],
            ("SELECT * FROM network_alerts WHERE id = %s", (42,)),
        )

    def test_module2_detail_handles_missing_optional_fields(self):
        conn = DetailConnection(
            network_alerts={
                5: make_network_alert_row(
                    5,
                    source_ip=None,
                    destination_ip=None,
                    capture_id=None,
                    detected_at=None,
                    acknowledged_at=None,
                    acknowledged_by=None,
                    resolved_at=None,
                    resolved_by=None,
                )
            }
        )
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_db] = lambda: conn

        response = TestClient(app).get("/api/v1/network/alerts/5")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertIsNone(body["source_ip"])
        self.assertIsNone(body["destination_ip"])
        self.assertIsNone(body["capture_id"])
        self.assertIsNone(body["detected_at"])
        self.assertIsNone(body["acknowledged_at"])
        self.assertIsNone(body["resolved_at"])

    def test_module5_detail_retrieval_returns_prediction_evidence_separately(self):
        conn = DetailConnection(prediction_alerts={84: make_prediction_alert_row(84)})
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_gate_db] = lambda: conn

        response = TestClient(app).get("/api/v1/alert-management/prediction-alerts/84")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["id"], 84)
        self.assertEqual(body["capture_id"], "cap-live-84")
        self.assertEqual(body["flow_id"], "flow-84")
        self.assertEqual(body["model_version"], "rf-cicids2017-v1")
        self.assertEqual(body["capture_source"], "live_capture")
        self.assertEqual(body["source_ip"], "192.0.2.50")
        self.assertEqual(body["source_port"], 51234)
        self.assertEqual(body["destination_ip"], "198.51.100.60")
        self.assertEqual(body["destination_port"], 443)
        self.assertEqual(body["protocol"], 6)
        self.assertAlmostEqual(body["attack_probability"], 0.912345)
        self.assertEqual(body["risk_score"], 9.12)
        self.assertEqual(body["predicted_class"], "ATTACK")
        self.assertIsNone(body["priority"])
        self.assertEqual(body["threshold_policy_version"], "pending-threshold-approval")
        self.assertEqual(body["prioritization_status"], "PENDING_THRESHOLD_APPROVAL")
        self.assertEqual(body["alert_mode"], "prediction_only")
        self.assertEqual(body["gate_state"], "available")
        self.assertFalse(body["operational_alert_generation_enabled"])
        self.assertNotIn("severity", body)
        self.assertNotIn("rule_name", body)
        self.assertNotIn("acknowledged_at", body)
        self.assertNotIn("resolved_at", body)
        self.assertIn(
            "WHERE id = %s",
            conn.queries[1][0],
        )
        self.assertEqual(conn.queries[1][1], (84,))

    def test_module5_detail_handles_null_fields_and_suppresses_unapproved_priority(self):
        conn = DetailConnection(
            prediction_alerts={
                19: make_prediction_alert_row(
                    19,
                    source_ip=None,
                    destination_ip=None,
                    source_port=None,
                    destination_port=None,
                    protocol=None,
                    priority="High",
                    prioritization_status="PENDING_THRESHOLD_APPROVAL",
                    threshold_policy_version="pending-threshold-approval",
                )
            }
        )
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_gate_db] = lambda: conn

        response = TestClient(app).get("/api/v1/alert-management/prediction-alerts/19")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertIsNone(body["source_ip"])
        self.assertIsNone(body["destination_ip"])
        self.assertIsNone(body["source_port"])
        self.assertIsNone(body["destination_port"])
        self.assertIsNone(body["protocol"])
        self.assertIsNone(body["priority"])

    def test_module5_detail_surfaces_priority_only_when_thresholds_are_approved(self):
        conn = DetailConnection(
            prediction_alerts={
                21: make_prediction_alert_row(
                    21,
                    priority="High",
                    priority_reason="Approved threshold policy policy-v2 assigned High.",
                    threshold_policy_version="policy-v2",
                    prioritization_status="PRIORITIZED",
                    alert_mode="operational",
                )
            },
            gates={
                "model_validation_approved": True,
                "risk_threshold_approved": True,
                "operational_enabled": True,
            },
        )
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_gate_db] = lambda: conn

        response = TestClient(app).get("/api/v1/alert-management/prediction-alerts/21")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["priority"], "High")
        self.assertTrue(body["operational_alert_generation_enabled"])

    def test_nonexistent_and_invalid_ids_for_both_endpoints(self):
        conn = DetailConnection()
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_db] = lambda: conn
        app.dependency_overrides[get_gate_db] = lambda: conn
        client = TestClient(app)

        for path in (
            "/api/v1/network/alerts/99999",
            "/api/v1/alert-management/prediction-alerts/99999",
        ):
            with self.subTest(not_found=path):
                response = client.get(path)
                self.assertEqual(response.status_code, 404)

        for path in (
            "/api/v1/network/alerts/not-an-id",
            "/api/v1/alert-management/prediction-alerts/not-an-id",
        ):
            with self.subTest(invalid=path):
                response = client.get(path)
                self.assertEqual(response.status_code, 422)

    def test_unauthorized_and_restricted_role_access(self):
        def unauthenticated():
            raise HTTPException(status_code=401, detail="Not authenticated")

        client = TestClient(app)
        app.dependency_overrides[get_current_user] = unauthenticated
        for path in (
            "/api/v1/network/alerts/42",
            "/api/v1/alert-management/prediction-alerts/84",
        ):
            with self.subTest(unauthenticated=path):
                self.assertEqual(client.get(path).status_code, 401)

        restricted_users = (
            make_user(roles=("security_analyst",), permissions=()),
            make_user(roles=("team_lead",), permissions=("network.view",)),
            make_user(roles=("viewer",), permissions=("network.view",)),
        )
        for user in restricted_users:
            app.dependency_overrides[get_current_user] = lambda u=user: u
            for path in (
                "/api/v1/network/alerts/42",
                "/api/v1/alert-management/prediction-alerts/84",
            ):
                with self.subTest(roles=user.roles, path=path):
                    self.assertEqual(client.get(path).status_code, 403)

        allowed_users = (
            make_user(roles=("administrator",), permissions=()),
            make_user(roles=("team_lead",), permissions=("alerts.view",)),
            make_user(roles=("security_analyst",), permissions=("alerts.view",)),
        )
        conn = DetailConnection(
            network_alerts={42: make_network_alert_row(42)},
            prediction_alerts={84: make_prediction_alert_row(84)},
        )
        app.dependency_overrides[get_db] = lambda: conn
        app.dependency_overrides[get_gate_db] = lambda: conn
        for user in allowed_users:
            app.dependency_overrides[get_current_user] = lambda u=user: u
            for path in (
                "/api/v1/network/alerts/42",
                "/api/v1/alert-management/prediction-alerts/84",
            ):
                with self.subTest(allowed_roles=user.roles, path=path):
                    self.assertEqual(client.get(path).status_code, 200)

    def test_module5_detail_fails_closed_when_database_unavailable(self):
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_gate_db] = lambda: None
        client = TestClient(app)

        self.assertEqual(
            client.get("/api/v1/alert-management/prediction-alerts/84").status_code,
            503,
        )

        failing_conn = DetailConnection(error=psycopg2.OperationalError("db down"))
        app.dependency_overrides[get_gate_db] = lambda: failing_conn
        self.assertEqual(
            client.get("/api/v1/alert-management/prediction-alerts/84").status_code,
            503,
        )


if __name__ == "__main__":
    unittest.main()
