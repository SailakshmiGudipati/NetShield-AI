from fastapi import HTTPException, status

from ..dependencies import CurrentUser
from ..repositories import incident_management_repo


def _require_operational_approvals(conn):
    gates = incident_management_repo.get_operational_gates_for_incident(conn)
    required_gates = (
        "model_validation_approved",
        "risk_threshold_approved",
        "operational_enabled",
    )
    if not isinstance(gates, dict) or any(
        type(gates.get(key)) is not bool for key in required_gates
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident management is unavailable because operational approval state is missing.",
        )
    if not all(gates[key] for key in required_gates):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Incident management requires all three operational approvals.",
        )


def list_incidents(conn, limit, offset):
    _require_operational_approvals(conn)
    return incident_management_repo.list_incidents(conn, limit, offset)


def get_incident_summary(conn):
    _require_operational_approvals(conn)
    return incident_management_repo.get_incident_summary(conn)


def get_incident(conn, incident_id):
    _require_operational_approvals(conn)
    incident = incident_management_repo.get_incident(conn, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return incident


def create_incident(conn, alert_id, payload, actor: CurrentUser):
    _require_operational_approvals(conn)
    try:
        incident_id, created = incident_management_repo.create_incident(
            conn,
            alert_id,
            payload.reason,
            payload.purpose,
            actor.id,
        )
    except incident_management_repo.IncidentAlertNotFound as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Prediction alert not found.",
        ) from exc
    except incident_management_repo.IncidentAlertNotEligible as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only eligible operational live-capture alerts can be converted into incidents.",
        ) from exc

    return {
        "created": created,
        "incident": incident_management_repo.get_incident(conn, incident_id),
    }


def update_incident_status(conn, incident_id, new_status, actor: CurrentUser):
    _require_operational_approvals(conn)
    updated = incident_management_repo.update_incident_status(
        conn,
        incident_id,
        new_status,
        actor.id,
    )
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return incident_management_repo.get_incident(conn, incident_id)


def add_investigation_note(conn, incident_id, note, actor: CurrentUser):
    _require_operational_approvals(conn)
    created_note = incident_management_repo.add_investigation_note(
        conn,
        incident_id,
        note,
        actor.id,
    )
    if created_note is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return {
        "note": created_note,
        "incident": incident_management_repo.get_incident(conn, incident_id),
    }
