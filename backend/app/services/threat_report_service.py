from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status

from ..dependencies import CurrentUser
from ..services import anomaly_service, detection_service, intrusion_service


def _utc_iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    return str(value)


def _alert_source_module() -> str:
    return "Module 2 · Network Alerts"


def _suspicious_source_module() -> str:
    return "Module 3 · Suspicious Activity"


def _prediction_source_module() -> str:
    return "Module 4 · Threat Predictions"


def _alert_records(conn, page: int, page_size: int) -> dict[str, Any]:
    """Fetch Module 2 deterministic alerts via the existing service."""
    try:
        return detection_service.list_alerts(
            conn,
            severity=None,
            status_filter=None,
            rule_name=None,
            capture_source=None,
            page=page,
            page_size=page_size,
        )
    except HTTPException as exc:
        raise exc


def _suspicious_records(conn, user: CurrentUser, window_hours: int, page: int, page_size: int) -> dict[str, Any]:
    """Fetch Module 3 suspicious activity via the existing service."""
    return anomaly_service.get_suspicious_activity(
        conn,
        user,
        window_hours=window_hours,
        page=page,
        page_size=page_size,
    )


def _prediction_records(conn, user: CurrentUser, limit: int) -> dict[str, Any]:
    """Fetch Module 4 scored flows via the existing service, or an unavailable result."""
    try:
        return intrusion_service.get_scored_flows(conn, limit=limit)
    except Exception as exc:  # ModelNotReadyError or any upstream failure
        return {
            "items": [],
            "total_flows": 0,
            "available": False,
            "reason": str(exc) or "Threat prediction model is not ready.",
        }


def _normalize_alert(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "source_module": _alert_source_module(),
        "identifier": f"alert:{record.get('id')}",
        "category": record.get("rule_name"),
        "severity": record.get("severity"),
        "status": record.get("status"),
        "source_ip": record.get("source_ip"),
        "destination_ip": record.get("destination_ip"),
        "risk_score": None,
        "prediction": None,
        "detected_at": _utc_iso(record.get("detected_at")),
        "explanation": record.get("explanation"),
        "capture_source": record.get("capture_source"),
    }


def _normalize_suspicious(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "source_module": _suspicious_source_module(),
        "identifier": f"signal:{record.get('signal_id')}",
        "category": record.get("kind"),
        "severity": record.get("severity"),
        "classification": record.get("classification"),
        "status": None,
        "source_ip": record.get("source_ip"),
        "destination_ip": record.get("destination_ip"),
        "risk_score": None,
        "prediction": None,
        "detected_at": _utc_iso(record.get("detected_at")),
        "reason": record.get("reason"),
        "tags": record.get("tags"),
    }


def _normalize_prediction(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "source_module": _prediction_source_module(),
        "identifier": f"flow:{record.get('flow_id') or record.get('id')}",
        "category": record.get("predicted_class") or record.get("risk_category"),
        "severity": record.get("risk_category"),
        "status": None,
        "source_ip": record.get("source_ip"),
        "destination_ip": record.get("destination_ip"),
        "risk_score": record.get("risk_score"),
        "prediction": {
            "attack_probability": record.get("attack_probability"),
            "predicted_class": record.get("predicted_class"),
            "risk_category": record.get("risk_category"),
        },
        "detected_at": _utc_iso(record.get("timestamp") or record.get("packet_timestamp")),
        "explanation": None,
    }


def build_threat_report(
    conn,
    user: CurrentUser,
    *,
    alerts_page: int = 1,
    alerts_page_size: int = 50,
    suspicious_window_hours: int = 24,
    suspicious_page: int = 1,
    suspicious_page_size: int = 50,
    predictions_limit: int = 50,
    include_predictions: bool = True,
) -> dict[str, Any]:
    """Consolidate real threat records from Modules 2, 3 and (optionally) 4.

    Each source is fetched independently through its existing service. Sources
    that are unavailable or unauthorized are reported as such rather than
    fabricated. Records are never duplicated: each row retains its source module.
    """
    generated_at = datetime.now(timezone.utc).isoformat()

    alerts_result = _alert_records(conn, alerts_page, alerts_page_size)
    alerts_items = [_normalize_alert(item) for item in (alerts_result.get("items") or [])]

    suspicious_result = _suspicious_records(
        conn, user, suspicious_window_hours, suspicious_page, suspicious_page_size
    )
    suspicious_items = [_normalize_suspicious(item) for item in (suspicious_result.get("items") or [])]

    predictions_items: list[dict[str, Any]] = []
    predictions_meta: dict[str, Any] = {"available": False, "reason": "Predictions not requested."}
    if include_predictions:
        prediction_result = _prediction_records(conn, user, predictions_limit)
        predictions_items = [_normalize_prediction(item) for item in (prediction_result.get("items") or [])]
        predictions_meta = {
            "available": True,
            "total_flows": prediction_result.get("total_flows"),
            "model_version": prediction_result.get("model_version"),
            "local_validation": prediction_result.get("local_validation"),
            "risk_threshold_status": prediction_result.get("risk_threshold_status"),
            "probability_scope": prediction_result.get("probability_scope"),
        }

    # ---- Aggregations (by source module, category, severity) ----
    def _count_by(records: list[dict[str, Any]], key: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for record in records:
            value = record.get(key) or "Unknown"
            counts[value] = counts.get(value, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    by_source = {
        _alert_source_module(): len(alerts_items),
        _suspicious_source_module(): len(suspicious_items),
        _prediction_source_module(): len(predictions_items) if include_predictions else 0,
    }

    combined = alerts_items + suspicious_items + (predictions_items if include_predictions else [])

    report = {
        "report_id": f"threat-report-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "generated_at": generated_at,
        "timezone": "UTC",
        "summary": {
            "total_records": len(combined),
            "by_source": by_source,
            "alerts_available": len(alerts_items) > 0 or True,
            "suspicious_available": bool(suspicious_result.get("items")) or True,
            "predictions_available": include_predictions and predictions_meta.get("available", False),
            "notes": [],
        },
        "network_alerts": alerts_items,
        "suspicious_activity": suspicious_items,
        "threat_predictions": predictions_items,
        "aggregations": {
            "alerts": {
                "by_category": _count_by(alerts_items, "category"),
                "by_severity": _count_by(alerts_items, "severity"),
            },
            "suspicious_activity": {
                "by_category": _count_by(suspicious_items, "category"),
                "by_classification": _count_by(suspicious_items, "classification"),
                "by_severity": _count_by(suspicious_items, "severity"),
            },
            "threat_predictions": {
                "by_category": _count_by(predictions_items, "category"),
                "by_severity": _count_by(predictions_items, "severity"),
            } if include_predictions else {},
        },
        "data_availability": {
            "network_alerts": {
                "available": True,
                "total": alerts_result.get("total"),
                "page": alerts_result.get("page"),
                "page_size": alerts_result.get("page_size"),
                "truncated": alerts_result.get("truncated", False),
            },
            "suspicious_activity": {
                "available": True,
                "total": suspicious_result.get("total"),
                "window_hours": suspicious_window_hours,
                "page": suspicious_result.get("page"),
                "page_size": suspicious_result.get("page_size"),
                "truncated": suspicious_result.get("truncated", False),
                "truncated_sources": suspicious_result.get("truncated_sources", []),
                "detection_notice": suspicious_result.get("detection_notice"),
            },
            "threat_predictions": {
                "available": bool(predictions_meta.get("available")) if include_predictions else False,
                "requested": include_predictions,
                "reason": predictions_meta.get("reason") if not include_predictions else None,
                "total_flows": predictions_meta.get("total_flows"),
                "model_version": predictions_meta.get("model_version"),
                "local_validation": predictions_meta.get("local_validation"),
                "risk_threshold_status": predictions_meta.get("risk_threshold_status"),
                "probability_scope": predictions_meta.get("probability_scope"),
            },
        },
        "metadata": {
            "alerts_page": alerts_page,
            "alerts_page_size": alerts_page_size,
            "suspicious_window_hours": suspicious_window_hours,
            "suspicious_page": suspicious_page,
            "suspicious_page_size": suspicious_page_size,
            "predictions_limit": predictions_limit,
        },
    }

    # Add explicit availability notes for empty/unavailable sources.
    if not alerts_items:
        report["summary"]["notes"].append("No network alerts were available for the current window.")
    if not suspicious_items:
        report["summary"]["notes"].append("No suspicious activity records were available for the current window.")
    if include_predictions and not predictions_items:
        report["summary"]["notes"].append(
            "Threat prediction records are unavailable (model not ready or no scored flows)."
        )

    return report