import unittest
from pathlib import Path

import psycopg2
from fastapi import HTTPException
from pydantic import ValidationError

from app.dependencies import CurrentUser
from app.models.schemas import NotificationPreferencesUpdate
from app.repositories import notification_repo
from app.routers.alert_management import (
    notification_history as notification_history_route,
    notification_preferences as notification_preferences_route,
    update_notification_preferences as update_preferences_route,
)
from app.services import notification_service
from app.services import notification_engine


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "011_module5_notifications.sql"
)


ALL_GATES = {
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


class NotificationFakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.result = None
        self.rowcount = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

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
        elif "SELECT email_enabled, sms_enabled" in normalized:
            self.result = self.connection.preferences
        elif "SELECT mobile_phone_ciphertext" in normalized:
            self.result = self.connection.preferences
        elif "INSERT INTO notification_preferences" in normalized:
            self.connection.preferences = {
                "email_enabled": params[1],
                "sms_enabled": params[2],
                "mobile_phone_ciphertext": (
                    self.connection.preferences or {}
                ).get("mobile_phone_ciphertext"),
                "mobile_phone_verified_at": (
                    self.connection.preferences or {}
                ).get("mobile_phone_verified_at"),
                "mobile_phone_last_four": (
                    self.connection.preferences or {}
                ).get("mobile_phone_last_four"),
            }
            self.result = self.connection.preferences
        elif "FROM prediction_alerts" in normalized and "FOR SHARE" in normalized:
            self.result = self.connection.alert
        elif "FROM incidents i" in normalized and "FOR SHARE" in normalized:
            self.result = self.connection.incident_event
        elif "FROM notification_preferences p" in normalized:
            self.result = self.connection.recipients
        elif "INSERT INTO notification_outbox" in normalized:
            key = params[4]
            if key in self.connection.outbox_keys:
                self.result = None
            else:
                self.connection.outbox_keys.add(key)
                self.connection.outbox.append({
                    "id": len(self.connection.outbox) + 1,
                    "alert_id": params[0],
                    "incident_id": params[1],
                    "recipient_user_id": params[2],
                    "channel": params[3],
                    "status": "queued",
                    "idempotency_key": key,
                })
                self.result = {"id": len(self.connection.outbox)}
        elif "SELECT COUNT(*) AS total" in normalized and "notification_outbox" in normalized:
            self.result = {"total": len(self.connection.history)}
        elif "FROM notification_outbox o" in normalized:
            self.result = self.connection.history
        else:
            raise AssertionError(f"Unexpected SQL: {normalized}")

    def fetchone(self):
        return self.result

    def fetchall(self):
        return self.result


class NotificationFakeConnection:
    def __init__(
        self,
        preferences=None,
        gates=None,
        recipients=None,
        alert=None,
        incident_event=None,
        history=None,
        database_error=None,
    ):
        self.preferences = preferences
        self.gates = ALL_GATES if gates is None else gates
        self.recipients = list(recipients or [])
        self.alert = alert or {
            "capture_source": "live_capture",
            "alert_mode": "operational",
        }
        self.incident_event = incident_event or {
            "capture_source": "live_capture",
            "alert_mode": "operational",
        }
        self.history = list(history or [])
        self.database_error = database_error
        self.outbox = []
        self.outbox_keys = set()
        self.queries = []

    def cursor(self):
        return NotificationFakeCursor(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class ProviderOutcomeCursor:
    def __init__(self, status):
        self.status = status
        self.rowcount = 0
        self.params = None

    def execute(self, query, params=None):
        self.params = params
        if "SET status = 'provider_accepted'" in query:
            if self.status == "sending":
                self.status = "provider_accepted"
                self.rowcount = 1
        elif "SET status = 'delivered'" in query:
            if self.status == "provider_accepted":
                self.status = "delivered"
                self.rowcount = 1
        elif "SET status = 'failed'" in query:
            if self.status in {"queued", "sending", "provider_accepted"}:
                self.status = "failed"
                self.rowcount = 1
        elif "SET status = 'unknown'" in query:
            if self.status == "sending":
                self.status = "unknown"
                self.rowcount = 1


class Module5NotificationPreferenceTests(unittest.TestCase):
    def test_email_sms_and_both_preferences(self):
        verified_phone = {
            "mobile_phone_ciphertext": b"encrypted-destination",
            "mobile_phone_verified_at": "verified",
            "mobile_phone_last_four": "1234",
        }
        for email_enabled, sms_enabled in (
            (True, False),
            (False, True),
            (True, True),
        ):
            with self.subTest(email=email_enabled, sms=sms_enabled):
                conn = NotificationFakeConnection(preferences=verified_phone.copy())
                result = notification_service.update_preferences(
                    conn,
                    25,
                    NotificationPreferencesUpdate(
                        email_enabled=email_enabled,
                        sms_enabled=sms_enabled,
                    ),
                )
                self.assertEqual(result["email_enabled"], email_enabled)
                self.assertEqual(result["sms_enabled"], sms_enabled)
                self.assertEqual(result["mobile_phone_last_four"], "1234")

    def test_sms_requires_existing_verified_encrypted_destination(self):
        conn = NotificationFakeConnection()
        with self.assertRaises(HTTPException) as raised:
            notification_service.update_preferences(
                conn,
                25,
                NotificationPreferencesUpdate(
                    email_enabled=False,
                    sms_enabled=True,
                ),
            )
        self.assertEqual(raised.exception.status_code, 409)
        self.assertIsNone(conn.preferences)

    def test_preference_and_history_routes_scope_only_to_authenticated_user(self):
        user = make_user(user_id=42, roles=("administrator",))
        conn = NotificationFakeConnection(preferences=None, history=[])
        notification_preferences_route(user=user, conn=conn)
        update_preferences_route(
            payload=NotificationPreferencesUpdate(
                email_enabled=True,
                sms_enabled=False,
            ),
            user=user,
            conn=conn,
        )
        notification_history_route(user=user, conn=conn, limit=50, offset=0)
        user_scoped_queries = [
            params
            for query, params in conn.queries
            if "WHERE user_id = %s" in query
            or "WHERE recipient_user_id = %s" in query
        ]
        self.assertTrue(user_scoped_queries)
        self.assertTrue(all(params[0] == 42 for params in user_scoped_queries))
        self.assertTrue(all("recipient_user_id = %s" in query for query, _ in conn.queries if "notification_outbox" in query))

    def test_history_preserves_recipient_event_channel_status_and_failure(self):
        row = {
            "recipient_user_id": 25,
            "recipient_name": "User 25",
            "channel": "sms",
            "incident_id": 8,
            "associated_alert_id": 4,
            "flow_id": "flow-1",
            "created_at": "2026-12-10T10:00:00Z",
            "status": "failed",
            "failure_reason": "Gateway rejected destination",
        }
        conn = NotificationFakeConnection(history=[row])
        result = notification_service.get_notification_history(
            conn,
            25,
            50,
            0,
        )
        self.assertEqual(result["items"][0], row)
        self.assertEqual(result["items"][0]["status"], "failed")
        self.assertEqual(
            result["items"][0]["failure_reason"],
            "Gateway rejected destination",
        )
        self.assertFalse(result["delivery_enabled"])

    def test_preference_schema_requires_strict_booleans(self):
        with self.assertRaises(ValidationError):
            NotificationPreferencesUpdate(email_enabled="true", sms_enabled=False)

    def test_missing_database_fails_closed_for_preferences_and_history(self):
        conn = NotificationFakeConnection(
            database_error=psycopg2.OperationalError("offline")
        )
        with self.assertRaises(HTTPException) as raised:
            notification_history_route(
                user=make_user(),
                conn=conn,
                limit=50,
                offset=0,
            )
        self.assertEqual(raised.exception.status_code, 503)


class Module5SharedNotificationEngineTests(unittest.TestCase):
    def test_alert_and_incident_events_share_queueing_and_deduplication(self):
        recipients = [
            {"user_id": 25, "email_enabled": True, "sms_enabled": True},
            {"user_id": 26, "email_enabled": True, "sms_enabled": False},
        ]
        conn = NotificationFakeConnection(recipients=recipients)
        with conn.cursor() as cursor:
            queued_alert = notification_engine.enqueue_alert_notifications(cursor, 9)
            queued_incident = notification_engine.enqueue_incident_notifications(cursor, 3)
            duplicate_alert = notification_engine.enqueue_alert_notifications(cursor, 9)
        self.assertEqual(queued_alert, 3)
        self.assertEqual(queued_incident, 3)
        self.assertEqual(duplicate_alert, 0)
        self.assertEqual(len(conn.outbox), 6)
        self.assertTrue(all(row["status"] == "queued" for row in conn.outbox))
        self.assertEqual(
            {row["channel"] for row in conn.outbox},
            {"email", "sms"},
        )
        self.assertTrue(
            any(row["incident_id"] == 3 and row["alert_id"] is None for row in conn.outbox)
        )

    def test_prediction_only_and_historical_alerts_never_enqueue(self):
        for alert in (
            {"capture_source": "live_capture", "alert_mode": "prediction_only"},
            {"capture_source": "historical_import", "alert_mode": "operational"},
        ):
            conn = NotificationFakeConnection(
                alert=alert,
                recipients=[{"user_id": 25, "email_enabled": True, "sms_enabled": False}],
            )
            with conn.cursor() as cursor, self.assertRaises(
                notification_engine.NotificationEventNotEligible
            ):
                notification_engine.enqueue_alert_notifications(cursor, 9)
            self.assertEqual(conn.outbox, [])

    def test_all_approval_gates_are_required_to_enqueue(self):
        keys = tuple(ALL_GATES)
        for disabled in keys:
            gates = dict(ALL_GATES)
            gates[disabled] = False
            conn = NotificationFakeConnection(
                gates=gates,
                recipients=[{"user_id": 25, "email_enabled": True, "sms_enabled": False}],
            )
            with conn.cursor() as cursor, self.subTest(gate=disabled), self.assertRaises(
                notification_engine.NotificationGateUnavailable
            ):
                notification_engine.enqueue_alert_notifications(cursor, 9)
            self.assertEqual(conn.outbox, [])

    def test_missing_or_unavailable_gate_state_fails_closed(self):
        for gates, db_error in (
            (None, None),
            (ALL_GATES, psycopg2.OperationalError("offline")),
        ):
            conn = NotificationFakeConnection(gates=gates, database_error=db_error)
            if db_error is None:
                conn.gates = None
            with conn.cursor() as cursor, self.assertRaises(
                (notification_engine.NotificationGateUnavailable, psycopg2.Error)
            ):
                notification_engine.enqueue_alert_notifications(cursor, 9)
            self.assertEqual(conn.outbox, [])

    def test_provider_is_unconfigured_and_delivery_stays_disabled(self):
        config = notification_engine.delivery_configuration()
        self.assertFalse(config["delivery_enabled"])
        self.assertEqual(config["email_provider"], "unconfigured")
        self.assertEqual(config["sms_provider"], "unconfigured")
        self.assertIn("Configure", config["configuration_requirement"])

    def test_provider_statuses_are_not_collapsed(self):
        accepted = ProviderOutcomeCursor("sending")
        self.assertTrue(notification_engine.record_provider_outcome(
            accepted,
            1,
            "provider_accepted",
            provider_message_id="provider-ref",
        ))
        self.assertEqual(accepted.status, "provider_accepted")

        delivered = ProviderOutcomeCursor("provider_accepted")
        self.assertTrue(notification_engine.record_provider_outcome(
            delivered,
            1,
            "delivered",
        ))
        self.assertEqual(delivered.status, "delivered")

        failed = ProviderOutcomeCursor("sending")
        self.assertTrue(notification_engine.record_provider_outcome(
            failed,
            1,
            "failed",
            failure_code="provider_rejected",
            failure_reason="Provider rejected the request",
        ))
        self.assertEqual(failed.status, "failed")

    def test_delivery_callback_cannot_skip_acceptance_or_omit_failure_reason(self):
        queued = ProviderOutcomeCursor("queued")
        self.assertFalse(notification_engine.record_provider_outcome(
            queued,
            1,
            "delivered",
        ))
        self.assertEqual(queued.status, "queued")
        with self.assertRaises(ValueError):
            notification_engine.record_provider_outcome(
                queued,
                1,
                "failed",
            )

    def test_migration_adds_incident_target_and_failure_history_safely(self):
        migration = " ".join(MIGRATION_PATH.read_text(encoding="utf-8").lower().split())
        self.assertIn("add column if not exists incident_id", migration)
        self.assertIn("add column if not exists failure_reason", migration)
        self.assertIn("alter column alert_id drop not null", migration)
        self.assertIn("check ((alert_id is not null) <> (incident_id is not null))", migration)
        self.assertIn("idx_notification_outbox_incident_user_channel", migration)
        self.assertIn("idx_notification_outbox_incident_created", migration)
        self.assertNotIn("delete from notification_outbox", migration)
        self.assertNotIn("drop table", migration)
        self.assertLess(
            migration.index("update notification_outbox set failure_reason"),
            migration.index("notification_outbox_failed_reason_required"),
        )
        self.assertLess(
            migration.index("update notification_outbox set provider_accepted_at"),
            migration.index("notification_outbox_acceptance_timestamp_consistent"),
        )


if __name__ == "__main__":
    unittest.main()
