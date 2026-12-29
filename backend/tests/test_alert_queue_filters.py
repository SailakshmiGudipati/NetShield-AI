import unittest
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.dependencies import CurrentUser, get_current_user, get_db
from app.main import app
from app.repositories import alert_management_repo
from app.routers.alert_management import get_gate_db, prediction_alerts
from app.routers.network import alerts as network_alerts_route
from app.services import detection_service


NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


def make_user(permissions=("alerts.view",), roles=("security_analyst",)):
    return CurrentUser(
        id=10,
        username="analyst",
        email="analyst@example.test",
        full_name="Security Analyst",
        status="active",
        roles=list(roles),
        permissions=set(permissions),
    )


def make_network_alert(
    alert_id,
    *,
    rule_name="High Packet Volume",
    severity="medium",
    status="open",
    source_ip="192.0.2.10",
    destination_ip="198.51.100.20",
    capture_source="live_capture",
):
    return {
        "id": alert_id,
        "rule_name": rule_name,
        "severity": severity,
        "status": status,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "capture_source": capture_source,
        "capture_id": f"cap-{alert_id}",
        "observed_count": 600,
        "threshold_value": 500,
        "window_seconds": 60,
        "explanation": "Heuristic signal only.",
        "detected_at": NOW,
        "acknowledged_at": None,
        "acknowledged_by": None,
        "resolved_at": None,
        "resolved_by": None,
    }


def make_prediction_alert(
    alert_id,
    *,
    capture_id="cap-live-1",
    flow_id="flow-1",
    model_version="rf-cicids2017-v1",
    source_ip="192.0.2.10",
    destination_ip="198.51.100.20",
    predicted_class="ATTACK",
    alert_mode="prediction_only",
    threshold_policy_version="pending-threshold-approval",
    prediction_rationale="Module 4 benchmark estimate.",
):
    return {
        "id": alert_id,
        "capture_id": capture_id,
        "flow_id": flow_id,
        "model_version": model_version,
        "capture_source": "live_capture",
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": 51000,
        "destination_port": 443,
        "protocol": 6,
        "attack_probability": 0.85,
        "risk_score": 8.5,
        "predicted_class": predicted_class,
        "priority": None if alert_mode == "prediction_only" else "High",
        "priority_reason": "Pending threshold approval.",
        "threshold_policy_version": threshold_policy_version,
        "detected_at": NOW,
        "prediction_rationale": prediction_rationale,
        "prioritization_status": (
            "PENDING_THRESHOLD_APPROVAL"
            if alert_mode == "prediction_only"
            else "PRIORITIZED"
        ),
        "alert_mode": alert_mode,
        "created_at": NOW,
    }


class FilterCursor:
    def __init__(self, connection):
        self.connection = connection
        self.one = None
        self.many = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, query, params=None):
        normalized = " ".join(query.split())
        self.connection.queries.append((normalized, params))
        if "FROM module5_operational_gates" in normalized:
            self.one = dict(self.connection.gates)
            return
        if "SELECT COUNT(*) AS total FROM network_alerts" in normalized:
            self.one = {"total": self.connection.total}
            return
        if "FROM network_alerts" in normalized:
            limit, offset = params[-2], params[-1]
            self.many = list(self.connection.rows[offset:offset + limit])
            return
        if "SELECT COUNT(*) AS total FROM prediction_alerts" in normalized:
            self.one = {"total": self.connection.total}
            return
        if "FROM prediction_alerts" in normalized:
            limit, offset = params[-2], params[-1]
            self.many = list(self.connection.rows[offset:offset + limit])
            return
        raise AssertionError(f"Unexpected SQL: {normalized}")

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.many


class FilterConnection:
    def __init__(self, rows=None, total=None, gates=None):
        self.rows = list(rows or [])
        self.total = len(self.rows) if total is None else total
        self.gates = gates or {
            "model_validation_approved": False,
            "risk_threshold_approved": False,
            "operational_enabled": False,
        }
        self.queries = []
        self.rollbacks = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def cursor(self):
        return FilterCursor(self)

    def rollback(self):
        self.rollbacks += 1


class Module2AlertFilterTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def test_list_alerts_parameterizes_existing_and_new_filters(self):
        rows = [make_network_alert(1), make_network_alert(2), make_network_alert(3)]
        conn = FilterConnection(rows=rows, total=12)

        result = detection_service.list_alerts(
            conn,
            severity="high",
            status_filter="open",
            rule_name="High Packet Volume",
            capture_source="live_capture",
            page=2,
            page_size=2,
            source_ip="192.0.2.10",
            destination_ip="198.51.100.20",
            search="Packet",
        )

        self.assertEqual(result["total"], 12)
        self.assertEqual(result["page"], 2)
        self.assertEqual(result["page_size"], 2)
        self.assertEqual([item["id"] for item in result["items"]], [3])

        count_sql, count_params = conn.queries[0]
        list_sql, list_params = conn.queries[1]
        for fragment in (
            "severity = %s",
            "status = %s",
            "rule_name = %s",
            "capture_source = %s",
            "source_ip = %s",
            "destination_ip = %s",
            "strpos(lower(COALESCE(rule_name, '')), lower(%s)) > 0",
            "strpos(lower(COALESCE(source_ip, '')), lower(%s)) > 0",
            "strpos(lower(COALESCE(destination_ip, '')), lower(%s)) > 0",
        ):
            self.assertIn(fragment, count_sql)
            self.assertIn(fragment, list_sql)

        expected_filter_params = [
            "high",
            "open",
            "High Packet Volume",
            "live_capture",
            "192.0.2.10",
            "198.51.100.20",
            "Packet",
            "Packet",
            "Packet",
        ]
        self.assertEqual(count_params, expected_filter_params)
        self.assertIn("LIMIT %s OFFSET %s", list_sql)
        self.assertEqual(list_params, [*expected_filter_params, 2, 2])

    def test_search_injection_payload_stays_bound_as_sql_parameter(self):
        conn = FilterConnection(rows=[])
        payload = "'; DROP TABLE network_alerts; --"

        detection_service.list_alerts(
            conn,
            severity=None,
            status_filter=None,
            rule_name=None,
            capture_source=None,
            page=1,
            page_size=25,
            search=payload,
        )

        count_sql, count_params = conn.queries[0]
        list_sql, list_params = conn.queries[1]
        self.assertNotIn("DROP TABLE", count_sql)
        self.assertNotIn("DROP TABLE", list_sql)
        self.assertEqual(count_params, [payload, payload, payload])
        self.assertEqual(list_params, [payload, payload, payload, 25, 0])

    def test_endpoint_supports_combined_filters_and_pagination(self):
        conn = FilterConnection(rows=[make_network_alert(7)], total=27)
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_db] = lambda: conn

        response = TestClient(app).get(
            "/api/v1/network/alerts",
            params={
                "search": "  192.0.2  ",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
                "severity": "medium",
                "status": "open",
                "rule_name": "High Packet Volume",
                "capture_source": "live_capture",
                "page": 2,
                "page_size": 25,
            },
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["total"], 27)
        self.assertEqual(body["page"], 2)
        self.assertEqual(body["page_size"], 25)

        _, count_params = conn.queries[0]
        self.assertEqual(
            count_params,
            [
                "medium",
                "open",
                "High Packet Volume",
                "live_capture",
                "192.0.2.10",
                "198.51.100.20",
                "192.0.2",
                "192.0.2",
                "192.0.2",
            ],
        )

    def test_endpoint_treats_blank_search_and_rule_name_as_unfiltered(self):
        conn = FilterConnection(rows=[make_network_alert(1)], total=1)
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_db] = lambda: conn

        response = TestClient(app).get(
            "/api/v1/network/alerts",
            params={"search": "   ", "rule_name": "   "},
        )

        self.assertEqual(response.status_code, 200)
        count_sql, count_params = conn.queries[0]
        self.assertNotIn("WHERE", count_sql)
        self.assertIsNone(count_params)

    def test_endpoint_rejects_invalid_filter_inputs(self):
        conn = FilterConnection()
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_db] = lambda: conn
        client = TestClient(app)

        invalid_cases = [
            {"source_ip": "not-an-ip"},
            {"destination_ip": "999.999.999.999"},
            {"severity": "critical"},
            {"status": "closed"},
            {"capture_source": "unknown"},
            {"page": 0},
            {"page_size": 501},
            {"search": "x" * 201},
        ]
        for params in invalid_cases:
            with self.subTest(params=params):
                response = client.get("/api/v1/network/alerts", params=params)
                self.assertEqual(response.status_code, 422)
        self.assertEqual(conn.queries, [])

    def test_direct_route_invocation_handles_default_query_params(self):
        conn = FilterConnection(rows=[make_network_alert(1)], total=1)

        result = network_alerts_route(user=make_user(), conn=conn)

        self.assertEqual(result["total"], 1)
        self.assertEqual(result["page"], 1)
        self.assertEqual(result["page_size"], 50)


class Module5PredictionAlertFilterTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def test_repository_applies_each_filter_with_parameterized_sql(self):
        filter_cases = [
            ("source_ip", "192.0.2.10", "source_ip = %s", ["192.0.2.10"]),
            ("destination_ip", "198.51.100.20", "destination_ip = %s", ["198.51.100.20"]),
            ("capture_id", "cap-live-1", "capture_id = %s", ["cap-live-1"]),
            ("flow_id", "flow-99", "flow_id = %s", ["flow-99"]),
            ("model_version", "rf-v1", "model_version = %s", ["rf-v1"]),
            ("predicted_class", "ATTACK", "predicted_class = %s", ["ATTACK"]),
            ("alert_mode", "prediction_only", "alert_mode = %s", ["prediction_only"]),
        ]
        for field, value, expected_sql, expected_params in filter_cases:
            with self.subTest(field=field):
                conn = FilterConnection(rows=[make_prediction_alert(1)], total=1)
                result = alert_management_repo.list_prediction_alerts(
                    conn, 25, 0, **{field: value}
                )
                self.assertEqual(result["total"], 1)
                count_sql, count_params = conn.queries[0]
                list_sql, list_params = conn.queries[1]
                self.assertIn(expected_sql, count_sql)
                self.assertIn(expected_sql, list_sql)
                self.assertEqual(count_params, expected_params)
                self.assertEqual(list_params, [*expected_params, 25, 0])

    def test_repository_search_and_combined_filters_stay_parameterized(self):
        rows = [make_prediction_alert(index) for index in range(1, 25)]
        conn = FilterConnection(rows=rows, total=24)
        search_payload = "'; DELETE FROM prediction_alerts; --"

        result = alert_management_repo.list_prediction_alerts(
            conn,
            10,
            20,
            search=search_payload,
            source_ip="2001:db8::1",
            destination_ip="2001:db8::2",
            capture_id="cap-live-1",
            flow_id="flow-7",
            model_version="rf-v2",
            predicted_class="BENIGN",
            alert_mode="operational",
        )

        self.assertEqual(result["total"], 24)
        self.assertEqual(len(result["items"]), 4)
        count_sql, count_params = conn.queries[0]
        list_sql, list_params = conn.queries[1]
        self.assertNotIn("DELETE FROM", count_sql)
        self.assertNotIn("DELETE FROM", list_sql)
        for column in (
            "source_ip",
            "destination_ip",
            "capture_id",
            "flow_id",
            "model_version",
            "predicted_class",
            "threshold_policy_version",
            "prediction_rationale",
        ):
            self.assertIn(f"strpos(lower(", count_sql)
            self.assertIn(column, count_sql)
        expected_params = [
            "2001:db8::1",
            "2001:db8::2",
            "cap-live-1",
            "flow-7",
            "rf-v2",
            "BENIGN",
            "operational",
            *([search_payload] * 8),
        ]
        self.assertEqual(count_params, expected_params)
        self.assertIn("LIMIT %s OFFSET %s", list_sql)
        self.assertEqual(list_params, [*expected_params, 10, 20])

    def test_endpoint_passes_all_filters_pagination_and_gate_metadata(self):
        rows = [
            make_prediction_alert(index, predicted_class="BENIGN")
            for index in range(1, 106)
        ]
        conn = FilterConnection(rows=rows, total=105)
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_gate_db] = lambda: conn

        response = TestClient(app).get(
            "/api/v1/alert-management/prediction-alerts",
            params={
                "limit": 100,
                "offset": 100,
                "search": "  estimate  ",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
                "capture_id": " cap-1 ",
                "flow_id": " flow-4 ",
                "model_version": " rf-v1 ",
                "predicted_class": "BENIGN",
                "alert_mode": "prediction_only",
            },
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["total"], 105)
        self.assertEqual(len(body["items"]), 5)
        self.assertEqual(body["gate_state"], "available")
        self.assertFalse(body["operational_alert_generation_enabled"])

        _, count_params = conn.queries[1]
        _, list_params = conn.queries[2]
        expected_filters = [
            "192.0.2.10",
            "198.51.100.20",
            "cap-1",
            "flow-4",
            "rf-v1",
            "BENIGN",
            "prediction_only",
            *(["estimate"] * 8),
        ]
        self.assertEqual(count_params, expected_filters)
        self.assertEqual(list_params, [*expected_filters, 100, 100])

    def test_endpoint_treats_blank_text_filters_as_unfiltered(self):
        conn = FilterConnection(rows=[make_prediction_alert(1)], total=1)
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_gate_db] = lambda: conn

        response = TestClient(app).get(
            "/api/v1/alert-management/prediction-alerts",
            params={
                "search": "   ",
                "capture_id": "  ",
                "flow_id": "\t",
                "model_version": "  ",
            },
        )

        self.assertEqual(response.status_code, 200)
        count_sql, count_params = conn.queries[1]
        self.assertNotIn("WHERE", count_sql)
        self.assertIsNone(count_params)

    def test_endpoint_rejects_invalid_filter_inputs(self):
        conn = FilterConnection()
        app.dependency_overrides[get_current_user] = lambda: make_user()
        app.dependency_overrides[get_gate_db] = lambda: conn
        client = TestClient(app)

        invalid_cases = [
            {"source_ip": "invalid-ip"},
            {"destination_ip": "256.1.1.1"},
            {"predicted_class": "MALICIOUS"},
            {"alert_mode": "auto"},
            {"limit": 0},
            {"limit": 501},
            {"offset": -1},
            {"search": "x" * 201},
            {"capture_id": "x" * 65},
            {"flow_id": "x" * 65},
            {"model_version": "x" * 161},
        ]
        for params in invalid_cases:
            with self.subTest(params=params):
                response = client.get(
                    "/api/v1/alert-management/prediction-alerts",
                    params=params,
                )
                self.assertEqual(response.status_code, 422)
        self.assertEqual(conn.queries, [])

    def test_direct_route_invocation_handles_default_query_params(self):
        conn = FilterConnection(rows=[make_prediction_alert(1)], total=1)

        result = prediction_alerts(user=make_user(), conn=conn)

        self.assertEqual(result["total"], 1)
        self.assertEqual(len(result["items"]), 1)
        _, list_params = conn.queries[2]
        self.assertEqual(list_params, [100, 0])


if __name__ == "__main__":
    unittest.main()
