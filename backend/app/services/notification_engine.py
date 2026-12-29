class NotificationGateUnavailable(RuntimeError):
    pass


class NotificationEventNotEligible(RuntimeError):
    pass


def delivery_configuration():
    return {
        "delivery_enabled": False,
        "email_provider": "unconfigured",
        "sms_provider": "unconfigured",
        "configuration_requirement": (
            "Configure an approved email provider and SMS gateway before "
            "queued notifications can be dispatched."
        ),
    }


def _require_operational_gates(cursor):
    cursor.execute(
        """
        SELECT model_validation_approved,
               risk_threshold_approved,
               operational_enabled
        FROM module5_operational_gates
        WHERE id = 1
        FOR SHARE
        """
    )
    row = cursor.fetchone()
    required = (
        "model_validation_approved",
        "risk_threshold_approved",
        "operational_enabled",
    )
    if not isinstance(row, dict) or any(
        type(row.get(key)) is not bool for key in required
    ):
        raise NotificationGateUnavailable(
            "Operational approval state is unavailable; notification enqueue was rejected."
        )
    if not all(row[key] for key in required):
        raise NotificationGateUnavailable(
            "All operational approvals are required before notification enqueue."
        )


def _enqueue_for_event(cursor, event_column, event_id, idempotency_prefix):
    cursor.execute(
        """
        SELECT p.user_id, p.email_enabled, p.sms_enabled
        FROM notification_preferences p
        JOIN users u ON u.id = p.user_id
        WHERE u.status = 'active'
          AND (p.email_enabled OR p.sms_enabled)
        FOR SHARE OF p
        """
    )
    recipients = cursor.fetchall()
    created = 0
    for recipient in recipients:
        for channel, enabled in (
            ("email", recipient["email_enabled"]),
            ("sms", recipient["sms_enabled"]),
        ):
            if not enabled:
                continue
            alert_id = event_id if event_column == "alert_id" else None
            incident_id = event_id if event_column == "incident_id" else None
            idempotency_key = (
                f"{idempotency_prefix}:{event_id}:user:{recipient['user_id']}:"
                f"channel:{channel}"
            )
            cursor.execute(
                """
                INSERT INTO notification_outbox (
                    alert_id, incident_id, recipient_user_id, channel,
                    status, idempotency_key
                )
                VALUES (%s, %s, %s, %s, 'queued', %s)
                ON CONFLICT DO NOTHING
                RETURNING id
                """,
                (
                    alert_id,
                    incident_id,
                    recipient["user_id"],
                    channel,
                    idempotency_key,
                ),
            )
            if cursor.fetchone() is not None:
                created += 1
    return created


def enqueue_alert_notifications(cursor, alert_id):
    _require_operational_gates(cursor)
    cursor.execute(
        """
        SELECT capture_source, alert_mode
        FROM prediction_alerts
        WHERE id = %s
        FOR SHARE
        """,
        (alert_id,),
    )
    alert = cursor.fetchone()
    if (
        alert is None
        or alert["capture_source"] != "live_capture"
        or alert["alert_mode"] != "operational"
    ):
        raise NotificationEventNotEligible(
            "Only operational live-capture alerts may enqueue notifications."
        )
    return _enqueue_for_event(cursor, "alert_id", alert_id, "alert")


def enqueue_incident_notifications(cursor, incident_id):
    _require_operational_gates(cursor)
    cursor.execute(
        """
        SELECT a.capture_source, a.alert_mode
        FROM incidents i
        JOIN prediction_alerts a ON a.id = i.alert_id
        WHERE i.id = %s
        FOR SHARE OF i, a
        """,
        (incident_id,),
    )
    incident = cursor.fetchone()
    if (
        incident is None
        or incident["capture_source"] != "live_capture"
        or incident["alert_mode"] != "operational"
    ):
        raise NotificationEventNotEligible(
            "Only incidents associated with operational live-capture alerts may enqueue notifications."
        )
    return _enqueue_for_event(cursor, "incident_id", incident_id, "incident")


def record_provider_outcome(
    cursor,
    notification_id,
    outcome,
    provider_message_id=None,
    failure_code=None,
    failure_reason=None,
):
    if outcome == "provider_accepted":
        cursor.execute(
            """
            UPDATE notification_outbox
            SET status = 'provider_accepted',
                provider_message_id = %s,
                provider_accepted_at = now(),
                failure_code = NULL,
                failure_reason = NULL,
                updated_at = now()
            WHERE id = %s AND status = 'sending'
            """,
            (provider_message_id, notification_id),
        )
    elif outcome == "delivered":
        cursor.execute(
            """
            UPDATE notification_outbox
            SET status = 'delivered',
                delivered_at = now(),
                updated_at = now()
            WHERE id = %s AND status = 'provider_accepted'
            """,
            (notification_id,),
        )
    elif outcome == "failed":
        if not failure_reason or not failure_reason.strip():
            raise ValueError("A failure reason is required for failed notifications.")
        cursor.execute(
            """
            UPDATE notification_outbox
            SET status = 'failed',
                failure_code = %s,
                failure_reason = %s,
                updated_at = now()
            WHERE id = %s
              AND status IN ('queued', 'sending', 'provider_accepted')
            """,
            (failure_code, failure_reason.strip(), notification_id),
        )
    elif outcome == "unknown":
        cursor.execute(
            """
            UPDATE notification_outbox
            SET status = 'unknown',
                failure_code = %s,
                failure_reason = %s,
                updated_at = now()
            WHERE id = %s AND status = 'sending'
            """,
            (failure_code, failure_reason, notification_id),
        )
    else:
        raise ValueError("Unsupported provider outcome.")
    return cursor.rowcount == 1
