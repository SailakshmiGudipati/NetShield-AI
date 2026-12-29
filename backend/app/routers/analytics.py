from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse

from ..dependencies import (
    CurrentUser,
    get_current_user,
    get_db,
    require_permissions,
)
from ..services import attack_trend_service, security_metrics_service, threat_report_export_service, threat_report_service

router = APIRouter(prefix="/analytics", tags=["analytics"])

# The consolidated report and attack trends draw on Module 2 alerts and
# Module 3 suspicious activity (both covered by alerts.view / network.alerts resource access).
REPORTS = require_permissions("alerts.view")


def _predictions_accessible(request: Request, user: CurrentUser, conn) -> bool:
    """Mirror the /intrusion/threats resource-access rule without raising."""
    if "network.view" not in user.permissions and not user.is_admin:
        return False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT classification FROM security_resource_classifications WHERE resource_key = %s",
                ("network.behavior",),
            )
            row = cur.fetchone()
        if row is None:
            # Fail closed: an unclassified resource is not accessible. This
            # intentionally mirrors require_resource_access, which denies when
            # the resource key has no classification (see dependencies.py).
            return False
        levels = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
        required = levels.get(row["classification"])
        current = levels.get(user.clearance_level)
        return required is not None and current is not None and current >= required
    except Exception:
        return False


def _include_predictions_flag(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    conn=Depends(get_db),
    include_predictions: bool = Query(default=True),
) -> bool:
    if not include_predictions:
        return False
    return _predictions_accessible(request, user, conn)


@router.get("/threat-report")
def threat_report(
    alerts_page: int = Query(default=1, ge=1),
    alerts_page_size: int = Query(default=50, ge=1, le=200),
    suspicious_window_hours: int = Query(default=24, ge=1, le=168),
    suspicious_page: int = Query(default=1, ge=1),
    suspicious_page_size: int = Query(default=50, ge=1, le=200),
    predictions_limit: int = Query(default=50, ge=1, le=200),
    include_predictions: bool = Query(default=True),
    _include_predictions: bool = Depends(_include_predictions_flag),
    user: CurrentUser = Depends(REPORTS),
    conn=Depends(get_db),
):
    report = threat_report_service.build_threat_report(
        conn,
        user,
        alerts_page=alerts_page,
        alerts_page_size=alerts_page_size,
        suspicious_window_hours=suspicious_window_hours,
        suspicious_page=suspicious_page,
        suspicious_page_size=suspicious_page_size,
        predictions_limit=predictions_limit,
        include_predictions=_include_predictions,
    )
    return report


@router.get("/threat-report/excel")
def threat_report_excel(
    alerts_page: int = Query(default=1, ge=1),
    alerts_page_size: int = Query(default=50, ge=1, le=200),
    suspicious_window_hours: int = Query(default=24, ge=1, le=168),
    suspicious_page: int = Query(default=1, ge=1),
    suspicious_page_size: int = Query(default=50, ge=1, le=200),
    predictions_limit: int = Query(default=50, ge=1, le=200),
    include_predictions: bool = Query(default=True),
    _include_predictions: bool = Depends(_include_predictions_flag),
    user: CurrentUser = Depends(REPORTS),
    conn=Depends(get_db),
):
    report = threat_report_service.build_threat_report(
        conn,
        user,
        alerts_page=alerts_page,
        alerts_page_size=alerts_page_size,
        suspicious_window_hours=suspicious_window_hours,
        suspicious_page=suspicious_page,
        suspicious_page_size=suspicious_page_size,
        predictions_limit=predictions_limit,
        include_predictions=_include_predictions,
    )
    content = threat_report_export_service._build_workbook(report)
    filename = f"threat-intel-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.xlsx"
    return StreamingResponse(
        iter([content]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/threat-report/pdf")
def threat_report_pdf(
    alerts_page: int = Query(default=1, ge=1),
    alerts_page_size: int = Query(default=50, ge=1, le=200),
    suspicious_window_hours: int = Query(default=24, ge=1, le=168),
    suspicious_page: int = Query(default=1, ge=1),
    suspicious_page_size: int = Query(default=50, ge=1, le=200),
    predictions_limit: int = Query(default=50, ge=1, le=200),
    include_predictions: bool = Query(default=True),
    _include_predictions: bool = Depends(_include_predictions_flag),
    user: CurrentUser = Depends(REPORTS),
    conn=Depends(get_db),
):
    report = threat_report_service.build_threat_report(
        conn,
        user,
        alerts_page=alerts_page,
        alerts_page_size=alerts_page_size,
        suspicious_window_hours=suspicious_window_hours,
        suspicious_page=suspicious_page,
        suspicious_page_size=suspicious_page_size,
        predictions_limit=predictions_limit,
        include_predictions=_include_predictions,
    )
    content = threat_report_export_service._build_pdf(report)
    filename = f"threat-intel-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.pdf"
    return StreamingResponse(
        iter([content]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/security-metrics")
def security_metrics(
    user: CurrentUser = Depends(REPORTS),
    conn=Depends(get_db),
):
    """Aggregate the five required security metrics from real data.

    Each metric is computed by a dedicated service function. Unavailable
    metrics are reported with their exact reason and are never assigned a
    fabricated score. Scores are on a 1-100 scale only when genuinely measurable.
    """
    prediction = security_metrics_service.threat_prediction_metric()
    forecasting = security_metrics_service.intrusion_forecasting_metric(conn)
    suspicious = security_metrics_service.suspicious_activity_metric(conn, user)
    database = security_metrics_service.database_health_metric()
    api_health = security_metrics_service.api_health_metric(conn, user)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "timezone": "UTC",
        "metrics": {
            "threat_prediction_accuracy": prediction,
            "intrusion_forecasting_accuracy": forecasting,
            "suspicious_activity": suspicious,
            "database_health": database,
            "api_health": api_health,
        },
        "notes": [
            "Scores represent different measurement dimensions (model performance, forecast "
            "accuracy, activity density, and service health) and should not be interpreted as "
            "interchangeable security guarantees. Unavailable metrics are shown rather than "
            "filled with estimated values.",
        ],
    }


@router.get("/attack-trends")
def attack_trends(
    start: datetime | None = Query(default=None, description="ISO-8601 range start (UTC)"),
    end: datetime | None = Query(default=None, description="ISO-8601 range end (UTC)"),
    user: CurrentUser = Depends(REPORTS),
    conn=Depends(get_db),
):
    """Historical attack/suspicious-activity trends and recurring patterns.

    Reuses Module 2 alerts (/network/alerts) and Module 3 suspicious activity
    (/network/suspicious-activity). Module 4 predictions are not persisted
    historically and are excluded. All timestamps are normalized to UTC.
    """
    now = datetime.now(timezone.utc)
    if end is None:
        end = now
    if start is None:
        # Default: last 30 days.
        start = end - timedelta(days=30)
    if start >= end:
        start = end - timedelta(days=1)

    report = attack_trend_service.build_attack_trends(
        conn,
        user,
        start=start,
        end=end,
    )
    return report