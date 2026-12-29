from ..services import notification_engine


class IncidentAlertNotFound(Exception):
    pass


class IncidentAlertNotEligible(Exception):
    pass


INCIDENT_SELECT = """
    SELECT i.id, i.alert_id, i.reason, i.purpose, i.status,
           i.created_by, creator.username AS created_by_username,
           i.created_at, i.updated_at, i.closed_at,
           a.capture_id, a.flow_id, a.capture_source, a.model_version,
           a.source_ip, a.destination_ip, a.source_port, a.destination_port,
           a.protocol, a.attack_probability, a.risk_score, a.predicted_class,
           a.priority, a.priority_reason, a.prediction_rationale,
           a.threshold_policy_version, a.detected_at, a.alert_mode
    FROM incidents i
    JOIN prediction_alerts a ON a.id = i.alert_id
    LEFT JOIN users creator ON creator.id = i.created_by
"""


def get_operational_gates_for_incident(conn):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT model_validation_approved,
                   risk_threshold_approved,
                   operational_enabled
            FROM module5_operational_gates
            WHERE id = 1
            FOR SHARE
            """
        )
        return cur.fetchone()


def list_incidents(conn, limit, offset):
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS total FROM incidents")
        total = cur.fetchone()["total"]
        cur.execute(
            f"""
            {INCIDENT_SELECT}
            ORDER BY i.updated_at DESC, i.id DESC
            LIMIT %s OFFSET %s
            """,
            (limit, offset),
        )
        return {"items": cur.fetchall(), "total": total}


def get_incident_summary(conn):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                COUNT(*) FILTER (WHERE status = 'Open') AS open_incidents,
                COUNT(*) FILTER (WHERE status = 'In Progress')
                    AS in_progress_incidents,
                COUNT(*) FILTER (WHERE status = 'Closed') AS closed_incidents
            FROM incidents
            """
        )
        return cur.fetchone()


def get_incident(conn, incident_id):
    with conn.cursor() as cur:
        cur.execute(
            f"{INCIDENT_SELECT} WHERE i.id = %s",
            (incident_id,),
        )
        incident = cur.fetchone()
        if incident is None:
            return None

        cur.execute(
            """
            SELECT h.id, h.previous_status, h.new_status, h.changed_at,
                   h.changed_by_user_id, u.username AS changed_by_username
            FROM incident_status_history h
            LEFT JOIN users u ON u.id = h.changed_by_user_id
            WHERE h.incident_id = %s
            ORDER BY h.changed_at ASC, h.id ASC
            """,
            (incident_id,),
        )
        history = cur.fetchall()
        cur.execute(
            """
            SELECT n.id, n.note, n.created_at, n.author_user_id,
                   u.username AS author_username
            FROM incident_investigation_notes n
            LEFT JOIN users u ON u.id = n.author_user_id
            WHERE n.incident_id = %s
            ORDER BY n.created_at ASC, n.id ASC
            """,
            (incident_id,),
        )
        notes = cur.fetchall()

    return {**incident, "history": history, "notes": notes}


def create_incident(conn, alert_id, reason, purpose, actor_id):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, capture_source, alert_mode
            FROM prediction_alerts
            WHERE id = %s
            FOR UPDATE
            """,
            (alert_id,),
        )
        alert = cur.fetchone()
        if alert is None:
            raise IncidentAlertNotFound()
        if (
            alert["capture_source"] != "live_capture"
            or alert["alert_mode"] != "operational"
        ):
            raise IncidentAlertNotEligible()

        cur.execute(
            "SELECT id FROM incidents WHERE alert_id = %s",
            (alert_id,),
        )
        existing = cur.fetchone()
        if existing is not None:
            return existing["id"], False

        cur.execute(
            """
            INSERT INTO incidents (
                alert_id, reason, purpose, created_by, status
            )
            VALUES (%s, %s, %s, %s, 'Open')
            RETURNING id
            """,
            (alert_id, reason, purpose, actor_id),
        )
        incident_id = cur.fetchone()["id"]
        cur.execute(
            """
            INSERT INTO incident_status_history (
                incident_id, previous_status, new_status, changed_by_user_id
            )
            VALUES (%s, NULL, 'Open', %s)
            """,
            (incident_id, actor_id),
        )
        notification_engine.enqueue_incident_notifications(cur, incident_id)
        return incident_id, True


def update_incident_status(conn, incident_id, new_status, actor_id):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT status FROM incidents WHERE id = %s FOR UPDATE",
            (incident_id,),
        )
        row = cur.fetchone()
        if row is None:
            return False
        previous_status = row["status"]
        if previous_status == new_status:
            return True

        cur.execute(
            """
            UPDATE incidents
            SET status = %s,
                updated_at = now(),
                closed_at = CASE WHEN %s = 'Closed' THEN now() ELSE NULL END
            WHERE id = %s
            """,
            (new_status, new_status, incident_id),
        )
        cur.execute(
            """
            INSERT INTO incident_status_history (
                incident_id, previous_status, new_status, changed_by_user_id
            )
            VALUES (%s, %s, %s, %s)
            """,
            (incident_id, previous_status, new_status, actor_id),
        )
        return True


def add_investigation_note(conn, incident_id, note, author_user_id):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id FROM incidents WHERE id = %s FOR UPDATE",
            (incident_id,),
        )
        if cur.fetchone() is None:
            return None
        cur.execute(
            """
            INSERT INTO incident_investigation_notes (
                incident_id, author_user_id, note
            )
            VALUES (%s, %s, %s)
            RETURNING id, note, created_at, author_user_id
            """,
            (incident_id, author_user_id, note),
        )
        return cur.fetchone()
