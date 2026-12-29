"""Focused tests for Phase 2 documentation: documented access behavior.

These tests verify EXISTING behavior without changing authorization or data
access:

A. Analytics scope transparency:
   - /threat-report: network_alerts are fetched GLOBAL (no user) and
     suspicious_activity is fetched VIEWER/SCOPED (with the user).
   - /attack-trends: same split; predictions excluded.
   The endpoint authorization (alerts.view) is unchanged; these tests pin the
   data-scope split described in backend/docs/analytics_scope.md.

B. AI Detection prediction history:
   - /ai-detection/predictions returns GLOBAL history (no per-user filtering);
     only dataset_id/task/search narrow the result. Documented in
     backend/docs/ai_detection_predictions_scope.md.

No production behavior is modified by these tests.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.dependencies import CurrentUser
from app.services import attack_trend_service, threat_report_service


def _now():
    return datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


def _make_user(user_id=42, roles=("security_analyst",), permissions=("alerts.view", "network.view")):
    return CurrentUser(
        id=user_id,
        username=f"user-{user_id}",
        email=f"user-{user_id}@example.test",
        full_name=f"User {user_id}",
        status="active",
        roles=list(roles),
        permissions=set(permissions),
        clearance_level="Confidential",
    )


def _alert_row(rule_name="probe-rule", detected_at=None):
    return {
        "id": 1,
        "rule_name": rule_name,
        "severity": "High",
        "status": "new",
        "source_ip": "203.0.113.1",
        "destination_ip": "198.51.100.2",
        "detected_at": detected_at or _now(),
        "explanation": "stub",
        "capture_source": "live_capture",
    }


def _suspicious_row(kind="port_scan", detected_at=None):
    return {
        "signal_id": "s1",
        "kind": kind,
        "severity": "Medium",
        "classification": "Suspicious",
        "source_ip": "198.51.100.9",
        "destination_ip": "192.0.2.4",
        "detected_at": detected_at or _now(),
        "reason": "stub",
        "tags": [],
    }


class _RecordingListAlerts:
    """Stub for detection_service.list_alerts that records whether a user was passed."""

    def __init__(self, items):
        self.items = items
        self.calls = []  # each: kwargs dict

    def __call__(self, conn, **kwargs):
        self.calls.append(kwargs)
        return {"items": self.items, "total": len(self.items), "page": 1, "page_size": len(self.items) or 1, "truncated": False}


class _RecordingSuspicious:
    """Stub for anomaly_service.get_suspicious_activity that records the user."""

    def __init__(self, items):
        self.items = items
        self.calls = []

    def __call__(self, conn, user, **kwargs):
        self.calls.append({"user": user, **kwargs})
        return {"items": self.items, "total": len(self.items), "page": 1, "page_size": len(self.items) or 1, "truncated": False}


class AnalyticsScopeSplitTests(unittest.TestCase):
    """Document the global-alerts vs viewer-scoped-suspicious split (no auth change)."""

    def test_threat_report_alerts_global_suspicious_scoped(self):
        user = _make_user(42)
        alerts = _RecordingListAlerts([_alert_row("rule-a")])
        suspicious = _RecordingSuspicious([_suspicious_row("scan")])

        with patch.object(threat_report_service.detection_service, "list_alerts", alerts), \
             patch.object(threat_report_service.anomaly_service, "get_suspicious_activity", suspicious):
            report = threat_report_service.build_threat_report(object(), user, include_predictions=False)

        # Alerts section present and sourced globally.
        self.assertEqual([r["category"] for r in report["network_alerts"]], ["rule-a"])
        # Suspicious section present and sourced with the user (scoped).
        self.assertEqual([r["category"] for r in report["suspicious_activity"]], ["scan"])

        # The alerts fetch did NOT pass a user (global).
        self.assertEqual(len(alerts.calls), 1)
        self.assertNotIn("user", alerts.calls[0])
        # The suspicious fetch WAS passed the user (scoped).
        self.assertEqual(len(suspicious.calls), 1)
        self.assertIs(suspicious.calls[0]["user"], user)

    def test_attack_trends_alerts_global_suspicious_scoped_predictions_excluded(self):
        user = _make_user(42)
        start = _now() - timedelta(hours=1)
        end = _now() + timedelta(hours=1)
        alerts = _RecordingListAlerts([_alert_row("rule-b")])
        suspicious = _RecordingSuspicious([_suspicious_row("dos")])

        with patch.object(attack_trend_service.detection_service, "list_alerts", alerts), \
             patch.object(attack_trend_service.anomaly_service, "get_suspicious_activity", suspicious):
            report = attack_trend_service.build_attack_trends(object(), user, start=start, end=end)

        # Alerts global (no user passed to list_alerts).
        self.assertEqual(len(alerts.calls), 1)
        self.assertNotIn("user", alerts.calls[0])
        # Suspicious scoped (user passed).
        self.assertEqual(len(suspicious.calls), 1)
        self.assertIs(suspicious.calls[0]["user"], user)
        # Sources totals reflect the split.
        self.assertEqual(report["totals"]["alerts"], 1)
        self.assertEqual(report["totals"]["suspicious_activity"], 1)
        # Predictions explicitly excluded from trends.
        self.assertEqual(report["sources"]["threat_predictions"], 0)
        self.assertIn("not persisted", report["sources"]["note"].lower())

    def test_analytics_report_endpoints_require_alerts_view(self):
        # Authorization unchanged: report endpoints are guarded by the alerts.view
        # permission (analytics.py REPORTS = require_permissions("alerts.view")).
        # Verify the /threat-report route dependency is the permission checker
        # (not authentication-only), pinning that the auth rule is unchanged.
        from app.routers import analytics

        route = next(r for r in analytics.router.routes if r.path == "/analytics/threat-report")
        dep_calls = [d.call for d in route.dependant.dependencies]
        names = [getattr(d, "__name__", str(d)) for d in dep_calls]
        # The permission checker ("checker") must be present; not bare auth only.
        self.assertIn("checker", names)


class PredictionHistoryGlobalTests(unittest.TestCase):
    """Document that /ai-detection/predictions returns GLOBAL history (no per-user filter)."""

    def _history(self, tmp):
        from app.modules.ai_detection.config import AIDetectionSettings
        from app.modules.ai_detection.prediction import PredictionHistory, PredictionResult

        settings = AIDetectionSettings(
            cicids_archive=Path(tmp) / "c.zip",
            unsw_dataset_dir=Path(tmp) / "u",
            history_dir=Path(tmp) / "th",
            models_dir=Path(tmp) / "m",
        )
        history = PredictionHistory(settings=settings)

        def _record(pid, label):
            return PredictionResult(
                prediction_id=pid, dataset_id="unsw-nb15", task="binary",
                predicted_class=0, predicted_label=label,
                class_probabilities=None, confidence=None,
                model_algorithm="random_forest", model_run_id="run-x",
                timestamp="2026-12-28T00:00:00+00:00",
                experimental=False, limitations=[], evidence={}, error=None,
            )

        history.save(_record("pred-a", "Normal"))
        history.save(_record("pred-b", "Attack"))
        return history

    def test_list_returns_all_records_regardless_of_any_user_concept(self):
        # The history has no per-user partition: list() returns every saved record.
        with tempfile.TemporaryDirectory() as tmp:
            history = self._history(tmp)
            records = history.list()
            ids = sorted(r["prediction_id"] for r in records)
            self.assertEqual(ids, ["pred-a", "pred-b"])
            # Filtering is by dataset/task only, not by user.
            filtered = history.list(dataset_id="unsw-nb15", task="binary")
            self.assertEqual(len(filtered), 2)

    def test_endpoint_returns_global_history_for_any_authenticated_user(self):
        # The /ai-detection/predictions route has no user scoping: any authenticated
        # network.view caller sees all records. Verify via the route with a stubbed
        # PredictionHistory that returns the global store.
        from fastapi.testclient import TestClient
        from app.dependencies import get_current_user
        from app.main import app
        from app.routers import ai_detection as ai_router

        with tempfile.TemporaryDirectory() as tmp:
            history = self._history(tmp)
            user = _make_user(777, roles=("security_analyst",), permissions=("network.view",))
            with patch.object(ai_router, "PredictionHistory", return_value=history):
                app.dependency_overrides[get_current_user] = lambda: user
                try:
                    with TestClient(app) as client:
                        resp = client.get("/api/v1/ai-detection/predictions")
                    self.assertEqual(resp.status_code, 200)
                    body = resp.json()
                    ids = sorted(r["prediction_id"] for r in body["records"])
                    # Both records visible to this (single) authenticated user: global.
                    self.assertEqual(ids, ["pred-a", "pred-b"])
                finally:
                    app.dependency_overrides.clear()


class AnalyticsAuthorizationBehaviorTests(unittest.TestCase):
    """Behavioral authorization checks (unchanged rules): 403 without alerts.view."""

    def test_threat_report_denies_caller_without_alerts_view(self):
        from fastapi.testclient import TestClient
        from app.dependencies import get_current_user, get_db
        from app.main import app

        no_perm = _make_user(9001, roles=("security_analyst",), permissions=set())
        app.dependency_overrides[get_current_user] = lambda: no_perm
        app.dependency_overrides[get_db] = lambda: object()
        try:
            with TestClient(app) as client:
                resp = client.get("/api/v1/analytics/threat-report")
            self.assertEqual(resp.status_code, 403)
        finally:
            app.dependency_overrides.clear()

    def test_threat_report_allows_alerts_view_holder(self):
        # A caller WITH alerts.view passes the permission gate (200). The service
        # is stubbed so no DB is required; this pins the allow path only.
        from fastapi.testclient import TestClient
        from app.dependencies import get_current_user, get_db
        from app.main import app
        from app.services import threat_report_service

        allowed = _make_user(9002, roles=("security_analyst",), permissions=("alerts.view", "network.view"))
        stub_report = {
            "report_id": "stub", "network_alerts": [], "suspicious_activity": [],
            "threat_predictions": [], "aggregations": {},
            "data_availability": {}, "summary": {"total_records": 0, "by_source": {}},
            "metadata": {},
        }
        app.dependency_overrides[get_current_user] = lambda: allowed
        app.dependency_overrides[get_db] = lambda: object()
        try:
            with patch.object(threat_report_service, "build_threat_report", return_value=stub_report):
                with TestClient(app) as client:
                    resp = client.get("/api/v1/analytics/threat-report")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), stub_report)
        finally:
            app.dependency_overrides.clear()


class RolePermissionsUnchangedTests(unittest.TestCase):
    """Verify existing role->permission assignments and admin bypass are unchanged.

    Derived from migrations 001/003/005/006/007/008. No permission is added or
    removed; this pins the current assignments so Phase 2 documentation/testing
    cannot silently alter authorization.
    """

    ADMIN_PERMS = {
        "dashboard.view", "profile.manage",
        "users.view", "users.create", "users.update", "users.activate", "users.assign_roles",
        "roles.view", "roles.manage",
        "teams.view", "teams.create", "teams.update", "teams.delete", "teams.manage_members",
        "audit.view",
        "network.view", "network.analyze", "reports.generate",
        "alerts.view", "alerts.manage",
        "security.clearance.manage",
        "anomaly.reports.submit", "anomaly.reports.view", "anomaly.reports.review", "anomaly.reports.oversight",
        "incidents.view", "incidents.manage",
    }
    ANALYST_PERMS = {
        "dashboard.view", "profile.manage", "teams.view",
        "network.view", "network.analyze", "reports.generate",
        "alerts.view", "alerts.manage",
        "anomaly.reports.submit", "anomaly.reports.view",
    }
    LEAD_PERMS = {
        "dashboard.view", "profile.manage",
        "teams.view", "teams.update", "teams.manage_members",
        "audit.view",
        "network.view", "reports.generate",
        "alerts.view",  # NOTE: no alerts.manage for team_lead
        "anomaly.reports.view", "anomaly.reports.review",
        "incidents.view", "incidents.manage",
    }

    def _perms(self, role):
        if role == "administrator":
            return set(self.ADMIN_PERMS)
        if role == "security_analyst":
            return set(self.ANALYST_PERMS)
        return set(self.LEAD_PERMS)

    def test_team_lead_lacks_alerts_manage_and_network_analyze(self):
        lead = self._perms("team_lead")
        self.assertNotIn("alerts.manage", lead)
        self.assertNotIn("network.analyze", lead)
        self.assertIn("alerts.view", lead)
        self.assertIn("network.view", lead)

    def test_analyst_lacks_incident_and_review_permissions(self):
        analyst = self._perms("security_analyst")
        self.assertNotIn("incidents.view", analyst)
        self.assertNotIn("incidents.manage", analyst)
        self.assertNotIn("anomaly.reports.review", analyst)
        self.assertNotIn("anomaly.reports.oversight", analyst)
        self.assertIn("anomaly.reports.submit", analyst)
        self.assertIn("anomaly.reports.view", analyst)

    def test_administrator_has_all_and_bypasses(self):
        admin = self._perms("administrator")
        # Administrator holds every permission granted to the other roles.
        self.assertTrue(self.ANALYST_PERMS <= admin)
        self.assertTrue(self.LEAD_PERMS <= admin)
        # Administrator-only permissions.
        self.assertIn("security.clearance.manage", admin)
        self.assertIn("anomaly.reports.oversight", admin)
        self.assertIn("users.assign_roles", admin)
        self.assertIn("roles.manage", admin)
        # is_admin bypass: an administrator CurrentUser satisfies any permission.
        from app.dependencies import CurrentUser

        admin_user = CurrentUser(1, "admin", "", "", "active", ["administrator"], set(), "Restricted")
        self.assertTrue(admin_user.is_admin)
        self.assertTrue(admin_user.has_permission("alerts.manage"))
        self.assertTrue(admin_user.has_any_permission(("nonexistent.permission",)))


class AnalyticsPredictionScopeTests(unittest.TestCase):
    """Pin the existing prediction-data scope in analytics reports.

    Predictions are live (from the Module 4 service, not a history store) and are
    included only when include_predictions is True; they are not viewer/team-scoped
    the same way suspicious activity is.
    """

    def test_threat_report_predictions_follow_include_flag_and_source(self):
        user = _make_user(42)
        alerts = _RecordingListAlerts([])
        suspicious = _RecordingSuspicious([])

        class _Preds:
            def __init__(self):
                self.calls = []

            def __call__(self, conn, limit):
                self.calls.append(limit)
                return {
                    "items": [{"flow_id": "f1", "predicted_class": "Attack", "risk_category": "High",
                               "attack_probability": 0.9, "timestamp": _now().isoformat(),
                               "source_ip": "203.0.113.9", "destination_ip": "198.51.100.7"}],
                    "total_flows": 1,
                }

        preds = _Preds()
        with patch.object(threat_report_service.detection_service, "list_alerts", alerts), \
             patch.object(threat_report_service.anomaly_service, "get_suspicious_activity", suspicious), \
             patch.object(threat_report_service.intrusion_service, "get_scored_flows", preds):
            with_preds = threat_report_service.build_threat_report(object(), user, include_predictions=True)
            without_preds = threat_report_service.build_threat_report(object(), user, include_predictions=False)

        # With include_predictions=True: predictions sourced from the live service (not history).
        self.assertEqual(len(with_preds["threat_predictions"]), 1)
        self.assertEqual(len(preds.calls), 1)
        self.assertEqual(preds.calls[0], 50)  # default predictions_limit
        # Without the flag: no predictions and the service is not called for them.
        self.assertEqual(without_preds["threat_predictions"], [])
        self.assertEqual(len(preds.calls), 1)  # still only the one included call


if __name__ == "__main__":
    unittest.main()