from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..database import get_connection, put_connection
from ..services import intrusion_service, network_service
from ..services import anomaly_service, detection_service


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _score(value: float | None) -> int | None:
    """Round a 0-1 fraction to a 1-100 integer, or None when unavailable."""
    if value is None:
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    if not (0.0 <= numeric <= 1.0):
        return None
    return max(1, min(100, int(round(numeric * 100))))


def _unavailable(reason: str, detail: str | None = None, source: str | None = None) -> dict[str, Any]:
    return {
        "score": None,
        "status": "Unavailable",
        "reason": reason,
        "detail": detail,
        "source": source,
        "last_updated": _utc_now(),
    }


def threat_prediction_metric() -> dict[str, Any]:
    """Threat Prediction Model Accuracy from the real Module 4 evaluation metadata.

    Uses only genuine accuracy. ROC-AUC/PR-AUC/balanced accuracy are surfaced
    separately and never substituted for accuracy. If no model bundle or no
    evaluation accuracy is available, the metric is Unavailable.
    """
    metadata = intrusion_service.get_model_metrics()
    if metadata is None:
        return _unavailable(
            "model_not_available",
            "No trained model bundle is loaded, so evaluation metrics cannot be read.",
            source="intrusion_service.get_model_metrics()",
        )

    evaluation = metadata.get("evaluation") or {}
    accuracy = evaluation.get("accuracy")
    local_validation = metadata.get("local_validation", "not_validated")
    dataset = metadata.get("dataset") or {}
    split = metadata.get("split") or {}
    row_counts = (split.get("row_counts") or {})
    status = "Validated" if local_validation == "validated" else "Not validated"

    if accuracy is None:
        return _unavailable(
            "accuracy_unavailable",
            "Model metadata is present but evaluation accuracy is not available.",
            source="intrusion_service.get_model_metrics()",
        )

    score = _score(accuracy)
    return {
        "score": score,
        "status": status,
        "reason": None if score is not None else "accuracy_out_of_range",
        "detail": (
            f"Accuracy {accuracy:.4f} on the test split "
            f"({row_counts.get('test', '—')} usable flows); "
            f"ROC-AUC {evaluation.get('roc_auc')}; "
            f"PR-AUC {evaluation.get('pr_auc')}; "
            f"balanced accuracy {evaluation.get('balanced_accuracy')}. "
            f"These are separate metrics; only accuracy is used for this score."
        ),
        "source": "intrusion_service.get_model_metrics()",
        "last_updated": _utc_now(),
        "validation_status": local_validation,
        "production_ready": False,
        "dataset": {
            "name": dataset.get("name"),
            "archive": dataset.get("archive_name"),
            "test_rows": row_counts.get("test"),
            "usable_total": row_counts.get("usable_total"),
        },
        "metrics": {
            "accuracy": accuracy,
            "balanced_accuracy": evaluation.get("balanced_accuracy"),
            "roc_auc": evaluation.get("roc_auc"),
            "pr_auc": evaluation.get("pr_auc"),
        },
        "probability_scope": metadata.get("probability_scope"),
        "risk_threshold_status": metadata.get("risk_threshold_status"),
    }


def intrusion_forecasting_metric(conn) -> dict[str, Any]:
    """Intrusion Forecasting Accuracy.

    Forecast *availability* is not accuracy. Without ground-truth outcomes
    and a stored evaluation metric, this is Unavailable with the exact reason.
    """
    try:
        forecast = intrusion_service.get_intrusion_forecast(conn)
    except Exception as exc:  # noqa: BLE001 - surface as unavailable
        return _unavailable("forecast_unavailable", str(exc), source="intrusion_service.get_intrusion_forecast(conn)")

    if not forecast.get("available"):
        reason = forecast.get("reason", "forecast_not_available")
        message = forecast.get("message") or "Forecast is not available."
        return _unavailable(reason, message, source="intrusion_service.get_intrusion_forecast(conn)")

    # If a forecast is produced, accuracy still requires evaluation data.
    accuracy = forecast.get("accuracy")
    if accuracy is None:
        return _unavailable(
            "forecast_accuracy_unavailable",
            "A forecast is available, but no ground-truth evaluation accuracy was produced.",
            source="intrusion_service.get_intrusion_forecast(conn)",
        )
    score = _score(accuracy)
    return {
        "score": score,
        "status": "Measured",
        "reason": None,
        "detail": f"Forecast accuracy {accuracy:.4f} from a valid evaluation.",
        "source": "intrusion_service.get_intrusion_forecast(conn)",
        "last_updated": _utc_now(),
    }


def suspicious_activity_metric(conn, user) -> dict[str, Any]:
    """Deterministic suspicious-activity level (1-100).

    Method (transparent and reproducible):
      1. Count suspicious signals (kind != Benign) in a 24h window.
      2. Count total packets in the same 24h window from /network/summary.
      3. rate = suspicious_signals / max(packets, 1).
      4. Map rate to 1-100 with a documented saturating scale:
         score = 100 * (1 - exp(-rate / 0.01)), clamped to [1, 100].

    The score reflects suspicious-signal density relative to observed traffic;
    it is NOT a system-security guarantee.
    """
    try:
        suspicious = anomaly_service.get_suspicious_activity(
            conn,
            user,
            window_hours=24,
            page=1,
            page_size=1,
        )
        summary = network_service.get_network_summary(conn)
    except Exception as exc:  # noqa: BLE001
        return _unavailable("suspicious_activity_unavailable", str(exc), source="anomaly_service/network_service")

    items = suspicious.get("items") or []
    # page_size=1 returns a single item but the total is authoritative.
    total_signals = suspicious.get("total") or 0
    # Classify within the returned page (may be 1 item) - use classification
    # counts if provided, otherwise infer from the single item.
    classification_counts = suspicious.get("classification_counts") or {}
    total_packets = (summary or {}).get("total_packets") or 0

    non_benign = sum(
        count
        for classification, count in classification_counts.items()
        if classification and classification.lower() != "benign"
    ) if classification_counts else 0

    # If classification_counts wasn't returned, fall back to the returned item.
    if not classification_counts and items:
        item = items[0]
        if (item.get("classification") or "").lower() != "benign":
            non_benign = 1

    if total_packets == 0 and total_signals == 0:
        return _unavailable(
            "no_data",
            "No packets or suspicious signals observed in the 24h window.",
            source="anomaly_service.get_suspicious_activity / network_service.get_network_summary",
        )

    rate = non_benign / max(total_packets, 1)
    # Saturating mapping: rate 0.01 -> ~63, rate 0.1 -> ~99.97, etc.
    score = max(1, min(100, int(round(100 * (1 - (2.718281828459045 ** (-rate / 0.01)))))))

    return {
        "score": score,
        "status": "Measured",
        "reason": None,
        "detail": (
            f"Non-benign suspicious signals: {non_benign} in the last 24h "
            f"(total signals {total_signals}); packets observed: {total_packets}. "
            f"Rate = {non_benign}/{max(total_packets, 1)} = {rate:.6g}; "
            f"score = 100 * (1 - e^(-rate/0.01)), clamped to 1-100."
        ),
        "source": "anomaly_service.get_suspicious_activity / network_service.get_network_summary",
        "last_updated": _utc_now(),
        "observation_period_hours": 24,
        "record_count": non_benign,
        "total_signals": total_signals,
        "packet_count": total_packets,
        "rate": rate,
        "calculation_method": "100 * (1 - exp(-(non_benign / max(packets, 1)) / 0.01)), clamped to [1,100]",
    }


def _db_health(conn) -> tuple[bool, str | None, str | None]:
    """Run a lightweight SELECT 1 to check genuine connectivity."""
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            row = cur.fetchone()
        ok = bool(row and row.get("ok") == 1)
        return ok, ("ok" if ok else "unexpected_result"), None
    except Exception as exc:  # noqa: BLE001
        return False, "error", str(exc)


def database_health_metric() -> dict[str, Any]:
    """Database connectivity via a real SELECT 1 through the app pool."""
    checked_at = _utc_now()
    conn = None
    try:
        conn = get_connection()
        ok, state, error = _db_health(conn)
        if ok:
            return {
                "score": 100,
                "status": "Healthy",
                "reason": None,
                "detail": "SELECT 1 succeeded through the application connection pool.",
                "source": "database.get_connection() + SELECT 1",
                "last_updated": checked_at,
                "checked_at": checked_at,
            }
        return {
            "score": 0,
            "status": "Degraded",
            "reason": state or "connectivity_check_failed",
            "detail": error or "SELECT 1 did not return the expected result.",
            "source": "database.get_connection() + SELECT 1",
            "last_updated": checked_at,
            "checked_at": checked_at,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "score": 0,
            "status": "Unavailable",
            "reason": "connection_unavailable",
            "detail": str(exc),
            "source": "database.get_connection()",
            "last_updated": checked_at,
            "checked_at": checked_at,
        }
    finally:
        if conn is not None:
            put_connection(conn)


def _probe(name: str, fn) -> dict[str, Any]:
    try:
        fn()
        return {"name": name, "ok": True, "detail": "ok"}
    except Exception as exc:  # noqa: BLE001
        return {"name": name, "ok": False, "detail": str(exc)}


def api_health_metric(conn, user) -> dict[str, Any]:
    """API health from several independent checks (not just /health).

    Probes: a genuine DB round-trip, the network summary aggregate, and a
    lightweight schema query. Score reflects the fraction of checks that
    succeed, so a single successful /health response cannot imply every API
    is healthy.
    """
    checked_at = _utc_now()
    results = [
        _probe("database_roundtrip", lambda: _db_health(conn)),
        _probe("network_summary", lambda: detection_service.get_summary(conn)),
        _probe("schema_query", lambda: _schema_query(conn)),
    ]
    successes = sum(1 for result in results if result["ok"])
    total = len(results)
    score = max(0, min(100, int(round(100 * successes / total))))
    if score == 100:
        status = "Healthy"
    elif score >= 50:
        status = "Degraded"
    else:
        status = "Unavailable"
    failures = [r["name"] for r in results if not r["ok"]]
    return {
        "score": score,
        "status": status,
        "reason": None if not failures else f"failed_checks:{','.join(failures)}",
        "detail": f"{successes}/{total} checks succeeded: " + "; ".join(
            f"{r['name']}={'ok' if r['ok'] else 'fail'}" for r in results
        ),
        "source": "DB round-trip, network summary aggregate, schema query",
        "last_updated": checked_at,
        "checked_at": checked_at,
        "checks": results,
    }


def _schema_query(conn) -> None:
    """Verify core tables are queryable (mirrors /health schema verification)."""
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('public.network_alerts') AS alerts, to_regclass('public.network_packets') AS packets")
        row = cur.fetchone()
    if not row or not row.get("alerts") or not row.get("packets"):
        raise RuntimeError("core tables not present")