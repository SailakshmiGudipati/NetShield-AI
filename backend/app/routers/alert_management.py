import logging
from typing import Annotated, Literal

import psycopg2
from psycopg2 import pool
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import IPvAnyAddress

from .. import database
from ..dependencies import CurrentUser, get_current_user, require_permissions
from ..models.schemas import (
    IncidentCreate,
    IncidentStatusUpdate,
    InvestigationNoteCreate,
    NotificationPreferencesUpdate,
)
from ..services import (
    alert_management_service,
    incident_management_service,
    notification_service,
)

router = APIRouter(prefix="/alert-management", tags=["alert management"])
STATUS_VIEW = require_permissions("network.view")
PREDICTION_ALERT_VIEW = require_permissions("alerts.view")
logger = logging.getLogger("netshield.alert_management")


def get_gate_db():
    try:
        conn = database.get_connection()
    except (psycopg2.Error, pool.PoolError):
        logger.exception("Failed to acquire database connection for gate status")
        yield None
        return

    try:
        yield conn
    finally:
        database.put_connection(conn)


def require_incident_permission(permission_code: str):
    def checker(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if user.is_admin:
            return user
        if (
            "security_analyst" in user.roles
            or "team_lead" not in user.roles
            or permission_code not in user.permissions
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return user

    return checker


INCIDENT_VIEW = require_incident_permission("incidents.view")
INCIDENT_MANAGE = require_incident_permission("incidents.manage")


def _require_incident_db(conn):
    if conn is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Incident management is unavailable because the database cannot be reached.",
        )


def _database_failure(exc):
    logger.exception("Incident management database operation failed")
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Incident management is temporarily unavailable.",
    ) from exc


@router.get("/status")
def alert_management_status(
    user: CurrentUser = Depends(STATUS_VIEW),
    conn=Depends(get_gate_db),
):
    return alert_management_service.get_operational_status(conn)


@router.get("/prediction-alerts")
def prediction_alerts(
    user: CurrentUser = Depends(PREDICTION_ALERT_VIEW),
    conn=Depends(get_gate_db),
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    search: Annotated[str | None, Query(max_length=200)] = None,
    source_ip: IPvAnyAddress | None = None,
    destination_ip: IPvAnyAddress | None = None,
    capture_id: Annotated[str | None, Query(max_length=64)] = None,
    flow_id: Annotated[str | None, Query(max_length=64)] = None,
    model_version: Annotated[str | None, Query(max_length=160)] = None,
    predicted_class: Literal["ATTACK", "BENIGN"] | None = None,
    alert_mode: Literal["prediction_only", "operational"] | None = None,
    sort_by: Literal[
        "created_at",
        "risk_score",
        "source_ip",
        "destination_ip",
    ] = "created_at",
    sort_order: Literal["asc", "desc"] = "desc",
):
    if conn is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Prediction alerts are unavailable because the database cannot be reached.",
        )
    try:
        with conn:
            return alert_management_service.get_prediction_alerts(
                conn,
                limit,
                offset,
                search=search.strip() if search and search.strip() else None,
                source_ip=str(source_ip) if source_ip is not None else None,
                destination_ip=(
                    str(destination_ip) if destination_ip is not None else None
                ),
                capture_id=capture_id.strip() if capture_id and capture_id.strip() else None,
                flow_id=flow_id.strip() if flow_id and flow_id.strip() else None,
                model_version=(
                    model_version.strip()
                    if model_version and model_version.strip()
                    else None
                ),
                predicted_class=predicted_class,
                alert_mode=alert_mode,
                sort_by=sort_by,
                sort_order=sort_order,
            )
    except psycopg2.Error as exc:
        logger.exception("Failed to retrieve prediction alert evidence")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Prediction alert evidence is unavailable.",
        ) from exc


@router.get("/prediction-alerts/{alert_id}")
def prediction_alert_details(
    alert_id: int,
    user: CurrentUser = Depends(PREDICTION_ALERT_VIEW),
    conn=Depends(get_gate_db),
):
    if conn is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Prediction alert evidence is unavailable because the database cannot be reached.",
        )
    try:
        with conn:
            detail = alert_management_service.get_prediction_alert(conn, alert_id)
    except psycopg2.Error as exc:
        logger.exception("Failed to retrieve prediction alert evidence details")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Prediction alert evidence is unavailable.",
        ) from exc
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Prediction alert not found.",
        )
    return detail


@router.get("/kpi-summary")
def kpi_summary(
    user: CurrentUser = Depends(PREDICTION_ALERT_VIEW),
    conn=Depends(get_gate_db),
):
    if conn is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Alert summary counts are unavailable because the database cannot be reached.",
        )
    try:
        with conn:
            return alert_management_service.get_kpi_summary(conn, user.id)
    except psycopg2.Error as exc:
        logger.exception("Failed to retrieve Module 5 KPI counts")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Alert summary counts are unavailable.",
        ) from exc


@router.get("/incidents")
def incidents(
    user: CurrentUser = Depends(INCIDENT_VIEW),
    conn=Depends(get_gate_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    _require_incident_db(conn)
    try:
        with conn:
            return incident_management_service.list_incidents(conn, limit, offset)
    except psycopg2.Error as exc:
        _database_failure(exc)


@router.get("/incidents/summary")
def incident_summary(
    user: CurrentUser = Depends(INCIDENT_VIEW),
    conn=Depends(get_gate_db),
):
    _require_incident_db(conn)
    try:
        with conn:
            return incident_management_service.get_incident_summary(conn)
    except psycopg2.Error as exc:
        _database_failure(exc)


@router.post("/incidents/from-alert/{alert_id}")
def create_incident_from_alert(
    alert_id: int,
    payload: IncidentCreate,
    user: CurrentUser = Depends(INCIDENT_MANAGE),
    conn=Depends(get_gate_db),
):
    _require_incident_db(conn)
    try:
        with conn:
            return incident_management_service.create_incident(
                conn,
                alert_id,
                payload,
                user,
            )
    except psycopg2.Error as exc:
        _database_failure(exc)


@router.get("/incidents/{incident_id}")
def incident_details(
    incident_id: int,
    user: CurrentUser = Depends(INCIDENT_VIEW),
    conn=Depends(get_gate_db),
):
    _require_incident_db(conn)
    try:
        with conn:
            return incident_management_service.get_incident(conn, incident_id)
    except psycopg2.Error as exc:
        _database_failure(exc)


@router.patch("/incidents/{incident_id}/status")
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    user: CurrentUser = Depends(INCIDENT_MANAGE),
    conn=Depends(get_gate_db),
):
    _require_incident_db(conn)
    try:
        with conn:
            return incident_management_service.update_incident_status(
                conn,
                incident_id,
                payload.status,
                user,
            )
    except psycopg2.Error as exc:
        _database_failure(exc)


@router.post("/incidents/{incident_id}/notes")
def add_incident_note(
    incident_id: int,
    payload: InvestigationNoteCreate,
    user: CurrentUser = Depends(INCIDENT_MANAGE),
    conn=Depends(get_gate_db),
):
    _require_incident_db(conn)
    try:
        with conn:
            return incident_management_service.add_investigation_note(
                conn,
                incident_id,
                payload.note,
                user,
            )
    except psycopg2.Error as exc:
        _database_failure(exc)


@router.get("/notifications/preferences")
def notification_preferences(
    user: CurrentUser = Depends(get_current_user),
    conn=Depends(get_gate_db),
):
    _require_incident_db(conn)
    try:
        with conn:
            return notification_service.get_preferences(conn, user.id)
    except psycopg2.Error as exc:
        logger.exception("Failed to retrieve notification preferences")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Notification preferences are unavailable.",
        ) from exc


@router.put("/notifications/preferences")
def update_notification_preferences(
    payload: NotificationPreferencesUpdate,
    user: CurrentUser = Depends(get_current_user),
    conn=Depends(get_gate_db),
):
    _require_incident_db(conn)
    try:
        with conn:
            return notification_service.update_preferences(
                conn,
                user.id,
                payload,
            )
    except psycopg2.Error as exc:
        logger.exception("Failed to update notification preferences")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Notification preferences could not be updated.",
        ) from exc


@router.get("/notifications/history")
def notification_history(
    user: CurrentUser = Depends(get_current_user),
    conn=Depends(get_gate_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    _require_incident_db(conn)
    try:
        with conn:
            return notification_service.get_notification_history(
                conn,
                user.id,
                limit,
                offset,
            )
    except psycopg2.Error as exc:
        logger.exception("Failed to retrieve notification history")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Notification history is unavailable.",
        ) from exc
