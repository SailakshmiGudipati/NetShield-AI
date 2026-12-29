import logging

import psycopg2

from ..services import notification_engine

logger = logging.getLogger("netshield.alert_management")

DISABLED_GATES = {
    "model_validation_approval": False,
    "risk_threshold_approval": False,
    "explicit_operational_enablement": False,
}
PENDING_THRESHOLD_POLICY_VERSION = "pending-threshold-approval"
ALLOWED_PRIORITIES = {"Low", "Medium", "High"}


class PredictionGateUnavailable(RuntimeError):
    pass


def _unavailable(reason):
    return {
        "state": "unavailable",
        "reason": reason,
        "gates": dict(DISABLED_GATES),
    }


def get_operational_gates(conn):
    if conn is None:
        logger.error("Module 5 operational gate database connection is unavailable")
        return _unavailable("database_unavailable")

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT model_validation_approved,
                       risk_threshold_approved,
                       operational_enabled
                FROM module5_operational_gates
                WHERE id = 1
                """
            )
            row = cur.fetchone()
    except (
        psycopg2.errors.UndefinedTable,
        psycopg2.errors.UndefinedColumn,
    ):
        logger.error("Module 5 operational gate configuration is unavailable")
        return _unavailable("gate_configuration_unavailable")
    except psycopg2.Error:
        logger.exception("Failed to retrieve Module 5 operational gate state")
        return _unavailable("database_unavailable")

    if row is None:
        logger.error("Module 5 operational gate singleton row is missing")
        return _unavailable("gate_state_missing")

    columns = {
        "model_validation_approval": "model_validation_approved",
        "risk_threshold_approval": "risk_threshold_approved",
        "explicit_operational_enablement": "operational_enabled",
    }
    try:
        values = {gate: row[column] for gate, column in columns.items()}
    except (KeyError, TypeError):
        logger.error("Module 5 operational gate state is incomplete")
        return _unavailable("gate_state_incomplete")

    if any(type(value) is not bool for value in values.values()):
        logger.error("Module 5 operational gate state contains missing values")
        return _unavailable("gate_state_incomplete")

    return {
        "state": "available",
        "reason": None,
        "gates": values,
    }


def persist_prediction_alerts(cursor, scoring_result, gate_state):
    items = scoring_result.get("items")
    if not isinstance(items, list):
        raise ValueError("Module 4 scoring result does not contain an item list.")
    eligible_items = [
        item for item in items
        if item.get("capture_source") == "live_capture"
    ]
    if not eligible_items:
        return 0

    if gate_state.get("state") != "available":
        raise PredictionGateUnavailable(
            "Operational gate state is unavailable; prediction transaction must retry."
        )

    gates = gate_state.get("gates")
    if (
        not isinstance(gates, dict)
        or set(gates) != set(DISABLED_GATES)
        or any(type(value) is not bool for value in gates.values())
    ):
        raise PredictionGateUnavailable(
            "Operational gate state is incomplete; prediction transaction must retry."
        )

    if scoring_result.get("probability_scope") != "cicids2017_benchmark_estimate":
        raise ValueError("Module 4 scoring result is not a benchmark estimate.")
    model_version = scoring_result.get("model_version")
    policy_version = scoring_result.get("threshold_policy_version")
    if not model_version or not policy_version:
        raise ValueError("Module 4 scoring result is missing model or policy identity.")

    thresholds_approved = (
        gates["risk_threshold_approval"]
        and scoring_result.get("risk_threshold_status") == "owner_reviewed"
        and policy_version != PENDING_THRESHOLD_POLICY_VERSION
    )
    operational_approved = all(gates.values()) and thresholds_approved
    created_count = 0

    for item in eligible_items:
        predicted_class = item.get("predicted_class")
        probability = item.get("attack_probability")
        risk_score = item.get("risk_score")
        if predicted_class not in {"ATTACK", "BENIGN"}:
            raise ValueError("Module 4 scoring result contains an invalid prediction class.")
        if probability is None or risk_score is None:
            raise ValueError("Module 4 scoring result is missing risk evidence.")

        priority = item.get("risk_category") if thresholds_approved else None
        if priority not in ALLOWED_PRIORITIES:
            priority = None
        prioritization_status = (
            "PRIORITIZED" if priority is not None
            else "PENDING_THRESHOLD_APPROVAL"
        )
        alert_mode = (
            "operational"
            if operational_approved and priority is not None
            else "prediction_only"
        )
        if priority is None:
            priority_reason = "Pending threshold approval."
        else:
            priority_reason = (
                f"Approved threshold policy {policy_version} assigned {priority}."
            )

        rationale = (
            "Module 4 CICIDS2017 benchmark estimate returned "
            f"attack_probability={float(probability):.6f}; its existing 0.5 "
            f"class cutoff yields {predicted_class}. The Module 4 risk score "
            f"is {float(risk_score):.2f}/10. "
            f"Prioritization state: {prioritization_status}. "
            "This is a prediction, not a confirmed threat."
        )
        cursor.execute(
            """
            INSERT INTO prediction_alerts (
                capture_id, flow_id, model_version, capture_source,
                source_ip, destination_ip, source_port, destination_port,
                protocol, attack_probability, risk_score, predicted_class,
                priority, priority_reason, threshold_policy_version,
                detected_at, prediction_rationale, prioritization_status,
                alert_mode
            )
            VALUES (
                %s, %s, %s, 'live_capture', %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
            ON CONFLICT (
                capture_id, flow_id, model_version, threshold_policy_version
            ) DO NOTHING
            RETURNING id
            """,
            (
                item["capture_id"],
                item["flow_id"],
                model_version,
                item.get("source_ip"),
                item.get("destination_ip"),
                item.get("source_port"),
                item.get("destination_port"),
                item.get("protocol"),
                float(probability),
                float(risk_score),
                predicted_class,
                priority,
                priority_reason,
                policy_version,
                item["last_seen"],
                rationale,
                prioritization_status,
                alert_mode,
            ),
        )
        inserted_alert = cursor.fetchone()
        if inserted_alert is not None:
            created_count += 1
            if alert_mode == "operational":
                notification_engine.enqueue_alert_notifications(
                    cursor,
                    inserted_alert["id"],
                )

    return created_count


PREDICTION_ALERT_SORT_COLUMNS = {
    "created_at": "created_at",
    "risk_score": "risk_score",
    "source_ip": "source_ip",
    "destination_ip": "destination_ip",
}
SORT_DIRECTIONS = {"asc": "ASC", "desc": "DESC"}


def list_prediction_alerts(
    conn,
    limit,
    offset,
    *,
    search=None,
    source_ip=None,
    destination_ip=None,
    capture_id=None,
    flow_id=None,
    model_version=None,
    predicted_class=None,
    alert_mode=None,
    sort_by="created_at",
    sort_order="desc",
):
    if sort_by not in PREDICTION_ALERT_SORT_COLUMNS or sort_order not in SORT_DIRECTIONS:
        raise ValueError("Invalid prediction alert sort option")
    sort_col = PREDICTION_ALERT_SORT_COLUMNS[sort_by]
    direction_sql = SORT_DIRECTIONS[sort_order]
    nulls_sql = " NULLS LAST" if sort_by in {"source_ip", "destination_ip"} else ""
    order_sql = f"ORDER BY {sort_col} {direction_sql}{nulls_sql}, id {direction_sql}"

    where = []
    params = []
    if source_ip:
        where.append("source_ip = %s")
        params.append(source_ip)
    if destination_ip:
        where.append("destination_ip = %s")
        params.append(destination_ip)
    if capture_id:
        where.append("capture_id = %s")
        params.append(capture_id)
    if flow_id:
        where.append("flow_id = %s")
        params.append(flow_id)
    if model_version:
        where.append("model_version = %s")
        params.append(model_version)
    if predicted_class:
        where.append("predicted_class = %s")
        params.append(predicted_class)
    if alert_mode:
        where.append("alert_mode = %s")
        params.append(alert_mode)
    if search:
        where.append(
            """(
                strpos(lower(COALESCE(source_ip, '')), lower(%s)) > 0
                OR strpos(lower(COALESCE(destination_ip, '')), lower(%s)) > 0
                OR strpos(lower(capture_id), lower(%s)) > 0
                OR strpos(lower(flow_id), lower(%s)) > 0
                OR strpos(lower(model_version), lower(%s)) > 0
                OR strpos(lower(predicted_class), lower(%s)) > 0
                OR strpos(lower(threshold_policy_version), lower(%s)) > 0
                OR strpos(lower(prediction_rationale), lower(%s)) > 0
            )"""
        )
        params.extend([search] * 8)
    where_sql = "WHERE " + " AND ".join(where) if where else ""

    with conn.cursor() as cursor:
        cursor.execute(
            f"SELECT COUNT(*) AS total FROM prediction_alerts {where_sql}",
            params if params else None,
        )
        total = cursor.fetchone()["total"]
        cursor.execute(
            f"""
            SELECT id, capture_id, flow_id, model_version, capture_source,
                   source_ip, destination_ip, source_port, destination_port,
                   protocol, attack_probability, risk_score, predicted_class,
                   priority, priority_reason, threshold_policy_version,
                   detected_at, prediction_rationale, prioritization_status,
                   alert_mode, created_at
            FROM prediction_alerts
            {where_sql}
            {order_sql}
            LIMIT %s OFFSET %s
            """,
            [*params, limit, offset],
        )
        return {"items": cursor.fetchall(), "total": total}


def get_prediction_alert(conn, alert_id):
    with conn.cursor() as cursor:
        cursor.execute(
            """
            SELECT id, capture_id, flow_id, model_version, capture_source,
                   source_ip, destination_ip, source_port, destination_port,
                   protocol, attack_probability, risk_score, predicted_class,
                   priority, priority_reason, threshold_policy_version,
                   detected_at, prediction_rationale, prioritization_status,
                   alert_mode, created_at
            FROM prediction_alerts
            WHERE id = %s
            """,
            (alert_id,),
        )
        return cursor.fetchone()


def get_kpi_summary(conn, user_id):
    with conn.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM network_alerts)
                    AS deterministic_alerts,
                (SELECT COUNT(*)
                 FROM prediction_alerts
                 WHERE alert_mode = 'prediction_only')
                    AS prediction_only_evidence,
                (SELECT COUNT(*)
                 FROM notification_outbox
                 WHERE recipient_user_id = %s
                   AND status = 'queued')
                    AS queued_notifications
            """,
            (user_id,),
        )
        return cursor.fetchone()
