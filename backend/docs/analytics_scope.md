# Analytics Report Scope Transparency

This document describes **which data each Analytics report section reads** and its
**access scope** (global vs. viewer/team-scoped). It is documentation only: it does
not change any data access, filtering, or authorization behavior.

## Authorization (unchanged)

All `/api/v1/analytics/*` report endpoints require the `alerts.view` permission
(`analytics.py: REPORTS = require_permissions("alerts.view")`). The
`/threat-report` and `/attack-trends` endpoints also compute predictions inclusion
via the clearance-aware `_predictions_accessible` helper (see
`backend/app/routers/analytics.py`). This document does not alter those rules.

## `/api/v1/analytics/threat-report` (and `/threat-report/excel`, `/threat-report/pdf`)

Implemented by `build_threat_report` in
`backend/app/services/threat_report_service.py`. The report has three top-level
sections plus aggregations:

| Section | Source function | Data access scope |
|---|---|---|
| `network_alerts` | `_alert_records` → `detection_service.list_alerts` | **Global** — fetched without a user/team filter; returns all deterministic Module 2 alerts system-wide. |
| `suspicious_activity` | `_suspicious_records` → `anomaly_service.get_suspicious_activity(conn, user, ...)` | **Viewer/team-scoped** — the existing anomaly service scopes records to the actor (administrator = all; team_lead = owned teams; others = self). |
| `threat_predictions` | `_prediction_records` → `intrusion_service.get_scored_flows` (when `include_predictions` and `_predictions_accessible` allows) | **Clearance-gated**, not viewer/team-scoped; included only when the caller passes the `network.behavior` resource check. Module 4 predictions are included live, not from a history store. |

Aggregations (`aggregations.alerts`, `aggregations.suspicious_activity`,
`aggregations.threat_predictions`) mirror their respective sections and inherit
the same scope. `data_availability` reports per-section totals/pagination.

**Transparency summary:** `network_alerts` is global; `suspicious_activity` is
viewer/team-scoped; `threat_predictions` is clearance-gated and live.

### Prediction data scope (where applicable)

- In `/threat-report`, the `threat_predictions` section is populated from the
  **live Module 4 prediction service** (`intrusion_service.get_scored_flows`), not
  from any prediction-history store. It is included only when
  `include_predictions=True` **and** the caller passes the clearance-aware
  `_predictions_accessible` check (the `network.behavior` resource classification).
  It is therefore **clearance-gated and not viewer/team-scoped** in the same way
  `suspicious_activity` is. When `include_predictions=False`, the section is empty
  and the service is not invoked for predictions.
- In `/attack-trends`, predictions are **excluded entirely** (Module 4 predictions
  are not persisted historically; see `sources.note`).
- In `/security-metrics`, the threat-prediction metric is derived from the live
  model/forecast path (not a history store), separate from the report sections above.

This prediction data is distinct from the AI Detection **prediction history**,
which is a separate global JSONL log (see
`ai_detection_predictions_scope.md`) and is not what these analytics reports read.

## `/api/v1/analytics/attack-trends`

Implemented by `build_attack_trends` in
`backend/app/services/attack_trend_service.py`. It consolidates historical Module 2
alerts and Module 3 suspicious activity and computes daily/weekly/hourly buckets,
recurring patterns, and recommendations.

| Section / input | Source function | Data access scope |
|---|---|---|
| `sources.network_alerts` / `totals.alerts` | `_fetch_alerts` → `detection_service.list_alerts` (no user) | **Global** — all alerts system-wide within the range. |
| `sources.suspicious_activity` / `totals.suspicious_activity` | `_fetch_suspicious` → `anomaly_service.get_suspicious_activity(conn, user, ...)` | **Viewer/team-scoped** — scoped to the actor. |
| `threat_predictions` | excluded | Module 4 predictions are not persisted historically and are excluded (see `sources.note`). |

The combined buckets (`daily`, `weekly_by_day_of_week`, `hourly`, `categories`),
`recurring_patterns`, and `recommendations` are computed over the union of the
(global) alerts and (viewer/team-scoped) suspicious records, deduplicated by
`(source_module, detected_at, category, source_ip)`.

**Transparency summary:** alerts are global; suspicious activity is
viewer/team-scoped; predictions are excluded from trends.

## Notes

- "Global" means the query is not scoped by the requesting user's team or identity;
  it returns records across the whole deployment for the requested window.
- "Viewer/team-scoped" means the existing service applies the actor's scope
  (see `anomaly_service._actor_scope` / `audit_service_query._scoped_actor_ids`).
- This document reflects current behavior and intentionally does not change it.
