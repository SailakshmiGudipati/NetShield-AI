from ..repositories import alert_management_repo


def get_operational_status(conn):
    gate_state = alert_management_repo.get_operational_gates(conn)
    available = gate_state["state"] == "available"
    gates = gate_state["gates"]
    return {
        "state": gate_state["state"],
        "reason": gate_state["reason"],
        "gates": gates,
        "operational_alert_generation_enabled": available and all(gates.values()),
    }


def get_prediction_alerts(conn, limit, offset, **filters):
    gate_state = alert_management_repo.get_operational_gates(conn)
    if gate_state["state"] != "available":
        conn.rollback()
    result = alert_management_repo.list_prediction_alerts(
        conn,
        limit,
        offset,
        **filters,
    )
    available = gate_state["state"] == "available"
    gates = gate_state["gates"]
    return {
        **result,
        "gate_state": gate_state["state"],
        "gate_reason": gate_state["reason"],
        "gates": gates,
        "operational_alert_generation_enabled": available and all(gates.values()),
    }


def get_prediction_alert(conn, alert_id):
    gate_state = alert_management_repo.get_operational_gates(conn)
    if gate_state["state"] != "available":
        conn.rollback()
    alert = alert_management_repo.get_prediction_alert(conn, alert_id)
    if alert is None:
        return None
    available = gate_state["state"] == "available"
    gates = gate_state["gates"]
    item = dict(alert)
    if (
        not (available and gates.get("risk_threshold_approval") is True)
        or item.get("prioritization_status") != "PRIORITIZED"
        or item.get("threshold_policy_version")
        == alert_management_repo.PENDING_THRESHOLD_POLICY_VERSION
    ):
        item["priority"] = None
    return {
        **item,
        "gate_state": gate_state["state"],
        "gate_reason": gate_state["reason"],
        "gates": gates,
        "operational_alert_generation_enabled": available and all(gates.values()),
    }


def get_kpi_summary(conn, user_id):
    return alert_management_repo.get_kpi_summary(conn, user_id)
