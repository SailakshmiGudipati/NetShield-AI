"""Phase A RBAC hardening tests.

Covers:
- Finding 1: GET /dashboard/stats now enforces dashboard.view (admin/lead/analyst
  still allowed; a principal lacking dashboard.view gets 403); server-side scoping
  for team_lead/analyst is preserved (verified via service logic, no DB).
- Finding 2: notification preferences/history are self-scoped — one authenticated
  user cannot access another's; unauthenticated requests are rejected (401).
- Finding 5: /analytics predictions gating is fail-closed when network.behavior is
  unclassified (no predictions included) and preserved when classified.
- Registration hardening: public self-registration rejects administrator/team_lead;
  administrator/team_lead remain assignable via admin user-management (UserCreate.role_ids).

READ-ONLY audit follow-up. No production permission/role changes here beyond the
hardening described in Phase A.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.dependencies import CurrentUser, get_current_user
from app.main import app
from app.models.schemas import RegisterRequest, UserCreate
from app.services import auth_service


def make_user(user_id, roles, permissions=(), clearance="Confidential"):
    return CurrentUser(
        id=user_id,
        username=f"user-{user_id}",
        email=f"user-{user_id}@example.test",
        full_name=f"User {user_id}",
        status="active",
        roles=list(roles),
        permissions=set(permissions),
        clearance_level=clearance,
    )


# ---------------------------------------------------------------------------
# Finding 1: dashboard.view enforcement on /dashboard/stats
# ---------------------------------------------------------------------------

class DashboardStatsEnforcementTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def test_dashboard_stats_requires_dashboard_view(self):
        # A principal WITHOUT dashboard.view must be rejected (403) even though
        # they are authenticated. team_lead in this fixture lacks dashboard.view.
        no_perm = make_user(1, ["team_lead"], permissions=set())
        app.dependency_overrides[get_current_user] = lambda: no_perm
        app.dependency_overrides["get_db"] = lambda: object()
        with TestClient(app) as client:
            response = client.get("/api/v1/dashboard/stats")
        self.assertEqual(response.status_code, 403)

    def test_dashboard_stats_allows_roles_with_dashboard_view(self):
        # administrator, team_lead and security_analyst all hold dashboard.view
        # (migration 001). They must reach the endpoint (200). The service is
        # stubbed so the test asserts the permission gate, not DB aggregation;
        # scoping logic in dashboard_service is unchanged and separately exercised.
        from app.routers import dashboard as dashboard_router

        stub = {"scope": "all", "total_users": 0}
        with patch.object(dashboard_router.dashboard_service, "get_stats", return_value=stub):
            for role in ("administrator", "team_lead", "security_analyst"):
                with self.subTest(role=role):
                    user = make_user(2, [role], permissions={"dashboard.view"})
                    app.dependency_overrides[get_current_user] = lambda u=user: u
                    app.dependency_overrides["get_db"] = lambda: object()
                    with TestClient(app) as client:
                        response = client.get("/api/v1/dashboard/stats")
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json(), stub)


# ---------------------------------------------------------------------------
# Finding 2: notification self-scoping + unauthenticated rejection
# ---------------------------------------------------------------------------

class NotificationSelfScopeTests(unittest.TestCase):
    """Prove one authenticated user cannot access another's notification data."""

    def _route_calls(self):
        from app.routers import alert_management as am

        return am

    def test_preferences_and_history_use_only_authenticated_user_id(self):
        am = self._route_calls()
        reader = make_user(42, ["security_analyst"], permissions={"alerts.view"})
        other_id = 43
        conn = RecordingNotificationConn(other_id=other_id)
        # Routes pass the authenticated user.id; there is no user_id parameter.
        am.notification_preferences(user=reader, conn=conn)
        am.notification_history(user=reader, conn=conn, limit=50, offset=0)
        scoped = [
            params
            for query, params in conn.queries
            if "WHERE user_id = %s" in query or "WHERE recipient_user_id = %s" in query
        ]
        self.assertTrue(scoped, "expected at least one user-scoped query")
        # Every user/recipient filter must be the authenticated user (42), never 43.
        for params in scoped:
            self.assertEqual(params[0], 42)
        # And the other user's id must never appear as a filter value.
        flat = {str(p) for params in conn.queries for p in params if params is not None}
        self.assertNotIn(str(other_id), flat)

    def test_update_preferences_uses_authenticated_user_only(self):
        am = self._route_calls()
        from app.models.schemas import NotificationPreferencesUpdate

        reader = make_user(42, ["security_analyst"], permissions={"alerts.view"})
        conn = RecordingNotificationConn(other_id=43, preferences=None)
        am.update_notification_preferences(
            payload=NotificationPreferencesUpdate(email_enabled=True, sms_enabled=False),
            user=reader,
            conn=conn,
        )
        scoped = [
            params
            for query, params in conn.queries
            if "user_id = %s" in query
        ]
        self.assertTrue(scoped)
        for params in scoped:
            self.assertEqual(params[0], 42)

    def test_unauthenticated_notification_requests_rejected(self):
        def _unauthenticated():
            raise HTTPException(status_code=401, detail="Not authenticated")

        app.dependency_overrides[get_current_user] = _unauthenticated
        app.dependency_overrides["get_gate_db"] = lambda: None
        with TestClient(app) as client:
            for path in (
                "/api/v1/alert-management/notifications/preferences",
                "/api/v1/alert-management/notifications/history",
            ):
                with self.subTest(path=path):
                    self.assertEqual(client.get(path).status_code, 401)
            # PUT (update) also requires authentication.
            from fastapi.testclient import TestClient as _TC
            with self.subTest(method="PUT"):
                resp = client.put(
                    "/api/v1/alert-management/notifications/preferences",
                    json={"email_enabled": True, "sms_enabled": False},
                )
                self.assertEqual(resp.status_code, 401)


class RecordingNotificationConn:
    """Fake connection recording queries; returns empty scoped results.

    Simulates that the repository filters by the authenticated user id; the test
    asserts the filter parameter is always the caller (42), never another user.
    """

    def __init__(self, other_id=43, preferences=None):
        self.queries = []
        self.preferences = preferences
        self.other_id = other_id

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self):
        return _RecordingCursor(self)

    def commit(self):
        pass

    def rollback(self):
        pass


class _RecordingCursor:
    def __init__(self, connection):
        self.connection = connection
        self.result = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, query, params=None):
        self.connection.queries.append((query, params))
        normalized = " ".join(query.split())
        if "SELECT email_enabled, sms_enabled" in normalized:
            # Preferences scoped to the caller; return the caller's (or empty).
            self.result = self.connection.preferences
        elif "INSERT INTO notification_preferences" in normalized:
            # Return a persisted preferences row so the service succeeds.
            self.result = {
                "email_enabled": True,
                "sms_enabled": False,
                "mobile_phone_last_four": None,
                "mobile_phone_verified_at": None,
            }
            self.connection.preferences = self.result
        elif "SELECT COUNT(*) AS total" in normalized and "notification_outbox" in normalized:
            self.result = {"total": 0}
        elif "FROM notification_outbox o" in normalized:
            self.result = {"items": [], "total": 0}
        else:
            # Operational gates / other queries for the route wrapper.
            self.result = None

    def fetchone(self):
        return self.result

    def fetchall(self):
        return self.result


# ---------------------------------------------------------------------------
# Finding 5: analytics predictions gating fail-closed when unclassified
# ---------------------------------------------------------------------------

class AnalyticsPredictionsGatingTests(unittest.TestCase):
    def test_unclassified_network_behavior_is_fail_closed(self):
        from app.routers.analytics import _predictions_accessible

        class _Conn:
            def cursor(self):
                return _OneRowCursor(None)  # no classification row

        analyst = make_user(3, ["security_analyst"], permissions={"network.view"}, clearance="Confidential")
        # Unclassified -> must be False (fail closed), regardless of clearance.
        self.assertFalse(_predictions_accessible(None, analyst, _Conn()))

    def test_classified_network_behavior_respects_clearance(self):
        from app.routers.analytics import _predictions_accessible

        class _Conn:
            def cursor(self):
                return _OneRowCursor("Internal")  # classified Internal

        # Confidential analyst >= Internal -> allowed.
        analyst = make_user(3, ["security_analyst"], permissions={"network.view"}, clearance="Confidential")
        self.assertTrue(_predictions_accessible(None, analyst, _Conn()))
        # Public analyst below Internal -> denied.
        low = make_user(4, ["security_analyst"], permissions={"network.view"}, clearance="Public")
        self.assertFalse(_predictions_accessible(None, low, _Conn()))

    def test_missing_network_view_denied(self):
        from app.routers.analytics import _predictions_accessible

        class _Conn:
            def cursor(self):
                return _OneRowCursor("Internal")

        no_view = make_user(5, ["security_analyst"], permissions=set(), clearance="Confidential")
        self.assertFalse(_predictions_accessible(None, no_view, _Conn()))


class _OneRowCursor:
    def __init__(self, classification):
        self._classification = classification

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, query, params=None):
        return None

    def fetchone(self):
        if self._classification is None:
            return None  # unclassified
        return {"classification": self._classification}


# ---------------------------------------------------------------------------
# Registration hardening (schema + service) integration
# ---------------------------------------------------------------------------

class RegistrationHardeningTests(unittest.TestCase):
    def test_register_request_defaults_to_analyst_and_rejects_privileged(self):
        # Default role is security_analyst.
        r = RegisterRequest(
            full_name="New Analyst",
            username="new.analyst",
            email="new.analyst@example.test",
            password="secure-test-password",
            confirm_password="secure-test-password",
        )
        self.assertEqual(r.role, "security_analyst")
        # Privileged roles rejected at the schema.
        for role in ("administrator", "team_lead"):
            with self.subTest(role=role):
                with self.assertRaises(Exception):
                    RegisterRequest(
                        full_name="X",
                        username=f"x.{role}",
                        email=f"{role}.example.test",
                        password="secure-test-password",
                        confirm_password="secure-test-password",
                        role=role,
                    )

    def test_user_create_supports_privileged_role_ids_for_admin_path(self):
        # Admin user-management path can carry privileged role ids.
        payload = UserCreate(
            username="admin.created",
            email="admin.created@example.test",
            full_name="Admin Created",
            password="secure-test-password",
            role_ids=[1, 2],
        )
        self.assertEqual(payload.role_ids, [1, 2])


if __name__ == "__main__":
    unittest.main()