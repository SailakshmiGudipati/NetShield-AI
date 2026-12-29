def get_preferences(conn, user_id):
    with conn.cursor() as cursor:
        cursor.execute(
            """
            SELECT email_enabled, sms_enabled, mobile_phone_last_four,
                   mobile_phone_verified_at
            FROM notification_preferences
            WHERE user_id = %s
            """,
            (user_id,),
        )
        return cursor.fetchone()


def save_preferences(conn, user_id, email_enabled, sms_enabled):
    with conn.cursor() as cursor:
        cursor.execute(
            """
            SELECT mobile_phone_ciphertext, mobile_phone_verified_at
            FROM notification_preferences
            WHERE user_id = %s
            FOR UPDATE
            """,
            (user_id,),
        )
        existing = cursor.fetchone()
        if sms_enabled and (
            existing is None
            or existing["mobile_phone_ciphertext"] is None
            or existing["mobile_phone_verified_at"] is None
        ):
            return None

        cursor.execute(
            """
            INSERT INTO notification_preferences (
                user_id, email_enabled, sms_enabled
            )
            VALUES (%s, %s, %s)
            ON CONFLICT (user_id) DO UPDATE
            SET email_enabled = EXCLUDED.email_enabled,
                sms_enabled = EXCLUDED.sms_enabled,
                updated_at = now()
            RETURNING email_enabled, sms_enabled, mobile_phone_last_four,
                      mobile_phone_verified_at
            """,
            (user_id, email_enabled, sms_enabled),
        )
        return cursor.fetchone()


def list_notification_history(conn, user_id, limit, offset):
    with conn.cursor() as cursor:
        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM notification_outbox
            WHERE recipient_user_id = %s
            """,
            (user_id,),
        )
        total = cursor.fetchone()["total"]
        cursor.execute(
            """
            SELECT o.id, o.recipient_user_id,
                   u.username AS recipient_username,
                   u.full_name AS recipient_name,
                   u.email AS recipient_email,
                   o.channel, o.status, o.failure_code, o.failure_reason,
                   o.attempt_count, o.provider_message_id,
                   o.provider_accepted_at, o.delivered_at,
                   o.created_at, o.updated_at,
                   o.alert_id, o.incident_id,
                   COALESCE(i.alert_id, a.id) AS associated_alert_id,
                   COALESCE(ia.flow_id, a.flow_id) AS flow_id,
                   COALESCE(ia.capture_id, a.capture_id) AS capture_id,
                   COALESCE(ia.source_ip, a.source_ip) AS source_ip,
                   COALESCE(ia.destination_ip, a.destination_ip) AS destination_ip,
                   i.status AS incident_status
            FROM notification_outbox o
            JOIN users u ON u.id = o.recipient_user_id
            LEFT JOIN prediction_alerts a ON a.id = o.alert_id
            LEFT JOIN incidents i ON i.id = o.incident_id
            LEFT JOIN prediction_alerts ia ON ia.id = i.alert_id
            WHERE o.recipient_user_id = %s
            ORDER BY o.created_at DESC, o.id DESC
            LIMIT %s OFFSET %s
            """,
            (user_id, limit, offset),
        )
        return {"items": cursor.fetchall(), "total": total}
