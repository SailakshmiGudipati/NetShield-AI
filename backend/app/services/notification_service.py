from fastapi import HTTPException, status

from ..repositories import notification_repo
from .notification_engine import delivery_configuration


def _serialize_preferences(row):
    row = row or {}
    verified = row.get("mobile_phone_verified_at") is not None
    return {
        "email_enabled": row.get("email_enabled", False),
        "sms_enabled": row.get("sms_enabled", False),
        "sms_destination_verified": verified,
        "mobile_phone_last_four": row.get("mobile_phone_last_four"),
        **delivery_configuration(),
    }


def get_preferences(conn, user_id):
    return _serialize_preferences(notification_repo.get_preferences(conn, user_id))


def update_preferences(conn, user_id, payload):
    row = notification_repo.save_preferences(
        conn,
        user_id,
        payload.email_enabled,
        payload.sms_enabled,
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "SMS preference requires an already verified encrypted mobile "
                "destination. This service does not collect or verify phone numbers."
            ),
        )
    return _serialize_preferences(row)


def get_notification_history(conn, user_id, limit, offset):
    result = notification_repo.list_notification_history(
        conn,
        user_id,
        limit,
        offset,
    )
    return {**result, **delivery_configuration()}
