from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException

from ..dependencies import CurrentUser
from ..services import anomaly_service, detection_service

# A recurring pattern is only declared when a day-of-week/hour bucket has at
# least this many observations and exceeds the baseline activity.
MIN_RECURRENCE_OBSERVATIONS = 3
# The bucket's count must be at least this multiple of the mean per-bucket
# activity to be considered elevated relative to history.
RECURRENCE_ELEVATION_MULTIPLIER = 1.5
# Need this many distinct days before recurring-day conclusions are offered.
MIN_DISTINCT_DAYS_FOR_WEEKLY = 2

DAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def _parse_ts(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _normalize_alert(record: dict[str, Any]) -> dict[str, Any] | None:
    ts = _parse_ts(record.get("detected_at"))
    if ts is None:
        return None
    return {
        "source_module": "Module 2 · Network Alerts",
        "source_kind": "alert",
        "category": record.get("rule_name") or "Unknown rule",
        "severity": record.get("severity"),
        "classification": None,
        "source_ip": record.get("source_ip"),
        "destination_ip": record.get("destination_ip"),
        "detected_at": ts.isoformat(),
        "status": record.get("status"),
        "explanation": record.get("explanation"),
    }


def _normalize_suspicious(record: dict[str, Any]) -> dict[str, Any] | None:
    ts = _parse_ts(record.get("detected_at"))
    if ts is None:
        return None
    return {
        "source_module": "Module 3 · Suspicious Activity",
        "source_kind": "suspicious",
        "category": record.get("kind") or "unknown_signal",
        "severity": record.get("severity"),
        "classification": record.get("classification"),
        "source_ip": record.get("source_ip"),
        "destination_ip": record.get("destination_ip"),
        "detected_at": ts.isoformat(),
        "status": None,
        "reason": record.get("reason"),
        "tags": record.get("tags"),
    }


def _fetch_alerts(conn, start: datetime, end: datetime, page_size: int = 200, max_pages: int = 50) -> list[dict[str, Any]]:
    """Page through /network/alerts within [start, end]."""
    records: list[dict[str, Any]] = []
    page = 1
    for _ in range(max_pages):
        result = detection_service.list_alerts(
            conn,
            severity=None,
            status_filter=None,
            rule_name=None,
            capture_source=None,
            page=page,
            page_size=page_size,
        )
        items = result.get("items") or []
        for item in items:
            ts = _parse_ts(item.get("detected_at"))
            if ts is not None and start <= ts <= end:
                normalized = _normalize_alert(item)
                if normalized:
                    records.append(normalized)
        total = result.get("total") or 0
        if len(items) < page_size or page * page_size >= total:
            break
        page += 1
    return records


def _fetch_suspicious(conn, user: CurrentUser, start: datetime, end: datetime, page_size: int = 200, max_pages: int = 50) -> list[dict[str, Any]]:
    """Page through /network/suspicious-activity within [start, end]."""
    records: list[dict[str, Any]] = []
    page = 1
    for _ in range(max_pages):
        result = anomaly_service.get_suspicious_activity(
            conn,
            user,
            start_time=start,
            end_time=end,
            window_hours=min(168, max(1, int((end - start).total_seconds() // 3600) or 1)),
            page=page,
            page_size=page_size,
        )
        items = result.get("items") or []
        for item in items:
            normalized = _normalize_suspicious(item)
            if normalized:
                records.append(normalized)
        total = result.get("total") or 0
        if len(items) < page_size or page * page_size >= total:
            break
        page += 1
    return records


def _bucket_counts(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Aggregate records into daily, weekly (day-of-week) and hourly buckets."""
    daily: dict[str, int] = Counter()
    by_dow: Counter[str] = Counter()
    by_hour: Counter[int] = Counter()
    categories: Counter[str] = Counter()

    for record in records:
        ts = _parse_ts(record.get("detected_at"))
        if ts is None:
            continue
        day_key = ts.date().isoformat()
        daily[day_key] += 1
        by_dow[DAY_NAMES[ts.weekday()]] += 1
        by_hour[ts.hour] += 1
        categories[record.get("category") or "Unknown"] += 1

    daily_series = [
        {"date": day, "count": count}
        for day, count in sorted(daily.items())
    ]
    # Day-of-week series ordered Monday..Sunday (0 for absent).
    dow_series = [{"day": DAY_NAMES[i], "count": by_dow.get(DAY_NAMES[i], 0)} for i in range(7)]
    # Hour series ordered 0..23 (0 for absent).
    hour_series = [{"hour": hour, "count": by_hour.get(hour, 0)} for hour in range(24)]
    category_series = [
        {"category": category, "count": count}
        for category, count in sorted(categories.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return daily_series, dow_series, hour_series, category_series


def _recurring_patterns(
    records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str | None]:
    """Detect recurring day-of-week/hour buckets above baseline.

    Groups records by (weekday, hour). A bucket is a candidate recurring
    period when it has >= MIN_RECURRENCE_OBSERVATIONS observations AND its
    count exceeds RECURRENCE_ELEVATION_MULTIPLIER times the mean per-bucket
    count across all observed buckets. A bucket is "possible" when it meets
    the observation threshold but not the elevation threshold; it is only
    "confirmed" when both thresholds are met and supported by >=2 distinct
    dates.
    """
    if not records:
        return [], "Insufficient historical data to identify reliable recurring attack patterns."

    buckets: Counter[tuple[int, int]] = Counter()
    bucket_dates: dict[tuple[int, int], set[str]] = defaultdict(set)
    for record in records:
        ts = _parse_ts(record.get("detected_at"))
        if ts is None:
            continue
        key = (ts.weekday(), ts.hour)
        buckets[key] += 1
        bucket_dates[key].add(ts.date().isoformat())

    if not buckets:
        return [], "Insufficient historical data to identify reliable recurring attack patterns."

    counts = list(buckets.values())
    mean_per_bucket = sum(counts) / len(counts)

    patterns: list[dict[str, Any]] = []
    for (weekday, hour), count in buckets.items():
        dates = sorted(bucket_dates[(weekday, hour)])
        elevated = count > mean_per_bucket * RECURRENCE_ELEVATION_MULTIPLIER
        if count < MIN_RECURRENCE_OBSERVATIONS:
            continue
        if elevated and len(dates) >= 2:
            confidence = "confirmed"
        elif elevated or len(dates) >= 2:
            confidence = "possible"
        else:
            continue
        patterns.append(
            {
                "day_of_week": DAY_NAMES[weekday],
                "hour": hour,
                "observations": count,
                "distinct_dates": len(dates),
                "supporting_dates": dates,
                "mean_per_bucket": round(mean_per_bucket, 3),
                "confidence": confidence,
            }
        )

    patterns.sort(key=lambda p: (-p["observations"], p["day_of_week"], p["hour"]))
    if not patterns:
        return [], "Insufficient historical data to identify reliable recurring attack patterns."
    return patterns, None


def _recommendations(
    records: list[dict[str, Any]],
    patterns: list[dict[str, Any]],
    categories: list[dict[str, Any]],
    insufficient_reason: str | None,
) -> list[dict[str, Any]]:
    recommendations: list[dict[str, Any]] = []
    if insufficient_reason:
        recommendations.append(
            {
                "type": "insufficient_data",
                "recommendation": "Continue collecting historical records; evidence is insufficient to identify reliable recurring patterns.",
                "basis": insufficient_reason,
            }
        )
        return recommendations

    if patterns:
        top = patterns[0]
        recommendations.append(
            {
                "type": "increase_monitoring",
                "recommendation": f"Increase monitoring during {top['day_of_week']} at hour {top['hour']:02d}:00.",
                "basis": (
                    f"{top['observations']} observations across {top['distinct_dates']} date(s) "
                    f"({', '.join(top['supporting_dates'][:5])}{'…' if len(top['supporting_dates']) > 5 else ''}); "
                    f"confidence: {top['confidence']}."
                ),
            }
        )

    if categories:
        top_category = categories[0]
        recommendations.append(
            {
                "type": "review_category",
                "recommendation": f"Review the frequently occurring category: {top_category['category']}.",
                "basis": f"{top_category['count']} record(s) across all sources.",
            }
        )

    if not recommendations:
        recommendations.append(
            {
                "type": "continue_collecting",
                "recommendation": "Continue collecting historical records to build a baseline.",
                "basis": "No elevated recurring period or dominant category identified.",
            }
        )
    return recommendations


def build_attack_trends(
    conn,
    user: CurrentUser,
    *,
    start: datetime,
    end: datetime,
    max_alerts: int = 2000,
    max_suspicious: int = 2000,
) -> dict[str, Any]:
    """Consolidate historical alerts and suspicious activity and compute trends."""
    alerts = _fetch_alerts(conn, start, end, page_size=200, max_pages=min(50, max_alerts // 200 + 1))
    suspicious = _fetch_suspicious(conn, user, start, end, page_size=200, max_pages=min(50, max_suspicious // 200 + 1))

    # Avoid double counting: dedupe by (source_module, detected_at, category, source_ip).
    seen: set[tuple[Any, ...]] = set()
    combined: list[dict[str, Any]] = []
    for record in alerts + suspicious:
        key = (
            record["source_module"],
            record["detected_at"],
            record["category"],
            record.get("source_ip"),
        )
        if key in seen:
            continue
        seen.add(key)
        combined.append(record)

    daily_series, dow_series, hour_series, category_series = _bucket_counts(combined)
    patterns, insufficient_reason = _recurring_patterns(combined)
    recommendations = _recommendations(combined, patterns, category_series, insufficient_reason)

    return {
        "range": {"start": start.isoformat(), "end": end.isoformat()},
        "timezone": "UTC",
        "sources": {
            "network_alerts": len(alerts),
            "suspicious_activity": len(suspicious),
            "threat_predictions": 0,
            "note": "Module 4 predictions are not persisted historically and are excluded.",
        },
        "totals": {
            "records": len(combined),
            "alerts": len(alerts),
            "suspicious_activity": len(suspicious),
        },
        "daily": daily_series,
        "weekly_by_day_of_week": dow_series,
        "hourly": hour_series,
        "categories": category_series,
        "recurring_patterns": patterns,
        "insufficient_reason": insufficient_reason,
        "recommendations": recommendations,
        "calculation_notes": {
            "daily": "Count of records grouped by UTC calendar date.",
            "weekly": "Count of records grouped by day of week (Monday..Sunday).",
            "hourly": "Count of records grouped by UTC hour (0-23).",
            "recurring": (
                f"Records grouped by (day-of-week, hour). A bucket is a candidate recurring period when "
                f"observations >= {MIN_RECURRENCE_OBSERVATIONS} and count > "
                f"{RECURRENCE_ELEVATION_MULTIPLIER} x mean-per-bucket; 'confirmed' requires >=2 distinct "
                f"dates, 'possible' otherwise. Single-event or sparse buckets are excluded."
            ),
        },
    }