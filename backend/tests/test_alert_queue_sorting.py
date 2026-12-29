import unittest
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.dependencies import CurrentUser, get_current_user, get_db
from app.main import app
from app.repositories import alert_management_repo
from app.routers.alert_management import get_gate_db
from app.services import detection_service


BASE_TIME = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
SEVERITY_RANK = {"informational": 1, "low": 2, "medium": 3, "high": 4}


def make_user():
    return CurrentUser(
        id=10,
        username="analyst",
        email="analyst@example.test",
        full_name="Security Analyst",
        status="active",
        roles=["security_analyst"],
        permissions={"alerts.view"},
    )


def make_network_row(
    alert_id,
    *,
    detected_at=BASE_TIME,
    severity="medium",
    rule_name="High Packet Volume",
    source_ip="192.0.2.10",
    destination_ip="198.51.100.20",
    status="open",
):
    return {
        "id": alert_id,
        "rule_name": rule_name,
        "severity": severity,
        "status": status,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "capture_source": "live_capture",
        "capture_id": f"cap-{alert_id}",
        "observed_count": 600,
        "threshold_value": 500,
        "window_seconds": 60,
        "explanation": "Heuristic signal only.",
        "detected_at": detected_at,
        "acknowledged_at": None,
        "acknowledged_by": None,
        "resolved_at": None,
        "resolved_by": None,
    }


def make_prediction_row(
    alert_id,
    *,
    created_at=BASE_TIME,
    risk_score=5.0,
    source_ip="192.0.2.10",
    destination_ip="198.51.100.20",
    predicted_class="ATTACK",
    alert_mode="prediction_only",
):
    return {
        "id": alert_id,
        "capture_id": "cap-live-1",
        "flow_id": f"flow-{alert_id}",
        "model_version": "rf-v1",
        "capture_source": "live_capture",
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": 51000,
        "destination_port": 443,
        "protocol": 6,
        "attack_probability": risk_score / 10.0,
        "risk_score": risk_score,
        "predicted_class": predicted_class,
        "priority": None if alert_mode == "prediction_only" else "High",
        "priority_reason": "Pending threshold approval.",
        "threshold_policy_version": "pending-threshold-approval",
        "detected_at": created_at,
        "prediction_rationale": "Module 4 benchmark estimate.",
        "prioritization_status": (
            "PENDING_THRESHOLD_APPROVAL"
            if alert_mode == "prediction_only"
            else "PRIORITIZED"
        ),
        "alert_mode": alert_mode,
        "created_at": created_at,
    }


def _apply_order(rows, normalized_sql):
    order_clause = normalized_sql.split("ORDER BY ", 1)[1].split(" LIMIT ", 1)[0]
    parts = [part.strip() for part in order_clause.split(",")]
    primary, secondary = parts[0], parts[1]
    reverse_secondary = secondary.endswith("DESC")

    def sort_key(row):
        return row["id"]

    ordered = sorted(rows, key=sort_key, reverse=reverse_secondary)

    reverse_primary = " DESC" in primary
    if primary.startswith("CASE severity"):
        ordered.sort(
            key=lambda row: SEVERITY_RANK.get(row["severity"], 0),
            reverse=reverse_primary,
        )
        return ordered

    field = primary.split()[0]
    nulls_last = "NULLS LAST" in primary
    non_null = [row for row in ordered if row[field] is not None]
    null_rows = [row for row in ordered if row[field] is None]
    non_null.sort(key=lambda row: row[field], reverse=reverse_primary)
    if nulls_last:
        return non_null + null_rows
    return (non_null + null_rows) if not reverse_primary else (null_rows + non_null)


class SortCursor:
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
            self.one = {"total": len(self.connection.rows)}
            return
        if "FROM network_alerts" in normalized:
            limit, offset = params[-2], params[-1]
            ordered = _apply_order(self.connection.rows, normalized)
            self.many = ordered[offset:offset + limit]
            return
        if "SELECT COUNT(*) AS total FROM prediction_alerts" in normalized:
            self.one = {"total": len(self.connection.rows)}
            return
        if "FROM prediction_alerts" in normalized:
            limit, offset = params[-2], params[-1]
            ordered = _apply_order(self.connection.rows, normalized)
            self.many = ordered[offset:offset + limit]
            return
        raise AssertionError(f"Unexpected SQL: {normalized}")

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.many


class SortConnection:
    def __init__(self, rows=None):
        self.rows = list(rows or [])
        self.gates = {
            "model_validation_approved": False,
            "risk_threshold_approved": False,
            "operational_enabled": False,
        }
        self.queries = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def cursor(self):
        return SortCursor(self)

    def rollback(self):
        pass


class Module2AlertSortingTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def _sample_rows(self):
        return [
            make_network_row(
                1,
                detected_at=BASE_TIME - timedelta(minutes=10),
                severity="low",
                rule_name="Port Concentration",
                source_ip="192.0.2.30",
                destination_ip="198.51.100.2",
            ),
            make_network_row(
                2,
                detected_at=BASE_TIME,
                severity="high",
                rule_name="High Packet Volume",
                source_ip="192.0.2.10",
                destination_ip=None,
            ),
            make_network_row(
                3,
                detected_at=BASE_TIME - timedelta(minutes=5),
                severity="informational",
                rule_name="Alpha Rule",
                source_ip=None,
                destination_ip="198.51.100.9",
            ),
            make_network_row(
                4,
                detected_at=BASE_TIME,
                severity="medium",
                rule_name="High Packet Volume",
                source_ip="192.0.2.20",
                destination_ip="198.51.100.1",
            ),
        ]

    def test_all_supported_sort_options_and_directions(self):
        rows = self._sample_rows()
        cases = [
            ("detected_at", "desc", [4, 2, 3, 1], "ORDER BY detected_at DESC, id DESC"),
            ("detected_at", "asc", [1, 3, 2, 4], "ORDER BY detected_at ASC, id ASC"),
            ("source_ip", "asc", [2, 4, 1, 3], "ORDER BY source_ip ASC NULLS LAST, id ASC"),
            ("source_ip", "desc", [1, 4, 2, 3], "ORDER BY source_ip DESC NULLS LAST, id DESC"),
            ("destination_ip", "asc", [4, 1, 3, 2], "ORDER BY destination_ip ASC NULLS LAST, id ASC"),
            ("destination_ip", "desc", [3, 1, 4, 2], "ORDER BY destination_ip DESC NULLS LAST, id DESC"),
            ("severity", "desc", [2, 4, 1, 3], "CASE severity"),
            ("severity", "asc", [3, 1, 4, 2], "CASE severity"),
            ("rule_name", "asc", [3, 2, 4, 1], "ORDER BY rule_name ASC, id ASC"),
            ("rule_name", "desc", [1, 4, 2, 3], "ORDER BY rule_name DESC, id DESC"),
        ]
        conn = SortConnection(rows)
        app.dependency_overrides[get_current_user] = make_user
        app.dependency_overrides[get_db] = lambda: conn
        client = TestClient(app)

        for sort_by, sort_order, expected_ids, expected_sql in cases:
            with self.subTest(sort_by=sort_by, sort_order=sort_order):
                conn.queries.clear()
                response = client.get(
                    "/api/v1/network/alerts",
                    params={"sort_by": sort_by, "sort_order": sort_order},
                )
                self.assertEqual(response.status_code, 200)
                body = response.json()
                self.assertEqual([item["id"] for item in body["items"]], expected_ids)
                list_sql, _ = conn.queries[1]
                self.assertIn(expected_sql, list_sql)

    def test_stable_secondary_id_ordering_across_pages_when_values_tie(self):
        rows = [
            make_network_row(10, severity="medium", detected_at=BASE_TIME),
            make_network_row(12, severity="medium", detected_at=BASE_TIME),
            make_network_row(11, severity="medium", detected_at=BASE_TIME),
            make_network_row(13, severity="medium", detected_at=BASE_TIME),
        ]
        conn = SortConnection(rows)
        app.dependency_overrides[get_current_user] = make_user
        app.dependency_overrides[get_db] = lambda: conn
        client = TestClient(app)

        page1 = client.get(
            "/api/v1/network/alerts",
            params={"sort_by": "severity", "sort_order": "desc", "page": 1, "page_size": 2},
        ).json()
        page2 = client.get(
            "/api/v1/network/alerts",
            params={"sort_by": "severity", "sort_order": "desc", "page": 2, "page_size": 2},
        ).json()

        self.assertEqual([item["id"] for item in page1["items"]], [13, 12])
        self.assertEqual([item["id"] for item in page2["items"]], [11, 10])
        self.assertEqual(page1["total"], 4)
        self.assertEqual(page2["total"], 4)

    def test_sorting_combines_with_filters_and_pagination(self):
        conn = SortConnection(self._sample_rows())
        app.dependency_overrides[get_current_user] = make_user
        app.dependency_overrides[get_db] = lambda: conn

        response = TestClient(app).get(
            "/api/v1/network/alerts",
            params={
                "search": "Packet",
                "severity": "high",
                "status": "open",
                "source_ip": "192.0.2.10",
                "sort_by": "rule_name",
                "sort_order": "asc",
                "page": 2,
                "page_size": 2,
            },
        )

        self.assertEqual(response.status_code, 200)
        list_sql, list_params = conn.queries[1]
        self.assertIn("severity = %s", list_sql)
        self.assertIn("status = %s", list_sql)
        self.assertIn("source_ip = %s", list_sql)
        self.assertIn("ORDER BY rule_name ASC, id ASC", list_sql)
        self.assertEqual(
            list_params,
            ["high", "open", "192.0.2.10", "Packet", "Packet", "Packet", 2, 2],
        )

    def test_invalid_sort_fields_and_directions_are_rejected(self):
        conn = SortConnection()
        app.dependency_overrides[get_current_user] = make_user
        app.dependency_overrides[get_db] = lambda: conn
        client = TestClient(app)

        for params in (
            {"sort_by": "id"},
            {"sort_by": "explanation"},
            {"sort_by": "detected_at; DROP TABLE network_alerts"},
            {"sort_order": "ascending"},
            {"sort_order": "DESC"},
        ):
            with self.subTest(params=params):
                response = client.get("/api/v1/network/alerts", params=params)
                self.assertEqual(response.status_code, 422)
        self.assertEqual(conn.queries, [])

        with self.assertRaises(HTTPException) as exc:
            detection_service.list_alerts(
                conn, None, None, None, None, 1, 25, sort_by="bad_col"
            )
        self.assertEqual(exc.exception.status_code, 422)


class Module5PredictionAlertSortingTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def _sample_rows(self):
        return [
            make_prediction_row(
                1,
                created_at=BASE_TIME - timedelta(minutes=10),
                risk_score=4.2,
                source_ip="192.0.2.30",
                destination_ip="198.51.100.3",
            ),
            make_prediction_row(
                2,
                created_at=BASE_TIME,
                risk_score=9.5,
                source_ip="192.0.2.10",
                destination_ip=None,
            ),
            make_prediction_row(
                3,
                created_at=BASE_TIME - timedelta(minutes=5),
                risk_score=9.5,
                source_ip=None,
                destination_ip="198.51.100.9",
            ),
            make_prediction_row(
                4,
                created_at=BASE_TIME,
                risk_score=1.5,
                source_ip="192.0.2.20",
                destination_ip="198.51.100.1",
            ),
        ]

    def test_all_supported_sort_options_and_directions(self):
        rows = self._sample_rows()
        cases = [
            ("created_at", "desc", [4, 2, 3, 1], "ORDER BY created_at DESC, id DESC"),
            ("created_at", "asc", [1, 3, 2, 4], "ORDER BY created_at ASC, id ASC"),
            ("risk_score", "desc", [3, 2, 1, 4], "ORDER BY risk_score DESC, id DESC"),
            ("risk_score", "asc", [4, 1, 2, 3], "ORDER BY risk_score ASC, id ASC"),
            ("source_ip", "asc", [2, 4, 1, 3], "ORDER BY source_ip ASC NULLS LAST, id ASC"),
            ("source_ip", "desc", [1, 4, 2, 3], "ORDER BY source_ip DESC NULLS LAST, id DESC"),
            ("destination_ip", "asc", [4, 1, 3, 2], "ORDER BY destination_ip ASC NULLS LAST, id ASC"),
            ("destination_ip", "desc", [3, 1, 4, 2], "ORDER BY destination_ip DESC NULLS LAST, id DESC"),
        ]
        conn = SortConnection(rows)
        app.dependency_overrides[get_current_user] = make_user
        app.dependency_overrides[get_gate_db] = lambda: conn
        client = TestClient(app)

        for sort_by, sort_order, expected_ids, expected_sql in cases:
            with self.subTest(sort_by=sort_by, sort_order=sort_order):
                conn.queries.clear()
                response = client.get(
                    "/api/v1/alert-management/prediction-alerts",
                    params={"sort_by": sort_by, "sort_order": sort_order},
                )
                self.assertEqual(response.status_code, 200)
                body = response.json()
                self.assertEqual([item["id"] for item in body["items"]], expected_ids)
                list_sql, _ = conn.queries[2]
                self.assertIn(expected_sql, list_sql)

    def test_stable_secondary_id_ordering_across_pages_when_risk_scores_tie(self):
        rows = [
            make_prediction_row(21, risk_score=8.0, created_at=BASE_TIME),
            make_prediction_row(24, risk_score=8.0, created_at=BASE_TIME),
            make_prediction_row(22, risk_score=8.0, created_at=BASE_TIME),
            make_prediction_row(23, risk_score=8.0, created_at=BASE_TIME),
        ]
        conn = SortConnection(rows)
        app.dependency_overrides[get_current_user] = make_user
        app.dependency_overrides[get_gate_db] = lambda: conn
        client = TestClient(app)

        page1 = client.get(
            "/api/v1/alert-management/prediction-alerts",
            params={"sort_by": "risk_score", "sort_order": "desc", "limit": 2, "offset": 0},
        ).json()
        page2 = client.get(
            "/api/v1/alert-management/prediction-alerts",
            params={"sort_by": "risk_score", "sort_order": "desc", "limit": 2, "offset": 2},
        ).json()

        self.assertEqual([item["id"] for item in page1["items"]], [24, 23])
        self.assertEqual([item["id"] for item in page2["items"]], [22, 21])
        self.assertEqual(page1["total"], 4)
        self.assertEqual(page2["total"], 4)

    def test_sorting_combines_with_filters_and_pagination(self):
        conn = SortConnection(self._sample_rows())
        app.dependency_overrides[get_current_user] = make_user
        app.dependency_overrides[get_gate_db] = lambda: conn

        response = TestClient(app).get(
            "/api/v1/alert-management/prediction-alerts",
            params={
                "search": "estimate",
                "predicted_class": "ATTACK",
                "alert_mode": "prediction_only",
                "capture_id": "cap-live-1",
                "sort_by": "risk_score",
                "sort_order": "desc",
                "limit": 2,
                "offset": 2,
            },
        )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["total"], 4)
        self.assertEqual(body["gate_state"], "available")
        list_sql, list_params = conn.queries[2]
        self.assertIn("capture_id = %s", list_sql)
        self.assertIn("predicted_class = %s", list_sql)
        self.assertIn("alert_mode = %s", list_sql)
        self.assertIn("ORDER BY risk_score DESC, id DESC", list_sql)
        self.assertEqual(
            list_params,
            [
                "cap-live-1",
                "ATTACK",
                "prediction_only",
                *(["estimate"] * 8),
                2,
                2,
            ],
        )

    def test_disallows_priority_severity_and_invalid_sort_options(self):
        conn = SortConnection()
        app.dependency_overrides[get_current_user] = make_user
        app.dependency_overrides[get_gate_db] = lambda: conn
        client = TestClient(app)

        for params in (
            {"sort_by": "priority"},
            {"sort_by": "severity"},
            {"sort_by": "id"},
            {"sort_by": "risk_score; DROP TABLE prediction_alerts"},
            {"sort_order": "up"},
            {"sort_order": "ASC"},
        ):
            with self.subTest(params=params):
                response = client.get(
                    "/api/v1/alert-management/prediction-alerts",
                    params=params,
                )
                self.assertEqual(response.status_code, 422)
        self.assertEqual(conn.queries, [])

        with self.assertRaises(ValueError):
            alert_management_repo.list_prediction_alerts(
                conn, 10, 0, sort_by="priority"
            )
        with self.assertRaises(ValueError):
            alert_management_repo.list_prediction_alerts(
                conn, 10, 0, sort_by="severity"
            )
        with self.assertRaises(ValueError):
            alert_management_repo.list_prediction_alerts(
                conn, 10, 0, sort_order="invalid"
            )


if __name__ == "__main__":
    unittest.main()
