"""Module 7 AI Detection dashboard API (Phase 5 frontend integration).

Additive HTTP surface for the AI Detection dashboard, isolated within Module 7.
Reuses Phase 1-4 services; does NOT retrain, enable live detection, or
generate automatic alerts. No database tables or migrations are introduced.

Endpoints:
  GET  /ai-detection/models              model status + performance comparison (training history)
  GET  /ai-detection/models/{key}        status/performance for one dataset/task
  GET  /ai-detection/schema              feature schemas and supported combinations
  POST /ai-detection/predict             single prediction
  POST /ai-detection/predict/batch       batch prediction
  GET  /ai-detection/predictions         prediction history (filters: dataset_id, task, search)
  GET  /ai-detection/predictions/{id}    single prediction record
  POST /ai-detection/analyze             behavioral analysis (single)
  POST /ai-detection/analyze/batch       behavioral analysis (batch)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from ..dependencies import CurrentUser, require_permissions
from ..modules.ai_detection.behavior import analyze_flow, analyze_flows
from ..modules.ai_detection.config import (
    CICIDS_FEATURE_COLUMNS,
    UNSW_ATTACK_CATEGORIES,
    UNSW_FEATURE_COLUMNS,
    get_ai_detection_settings,
)
from ..modules.ai_detection.history import read_run_history
from ..modules.ai_detection.prediction import PredictionHistory, PredictionService, _build_model_status

router = APIRouter(prefix="/ai-detection", tags=["ai detection"])
VIEW = require_permissions("network.view")

# Supported combinations: (dataset_id, task)
SUPPORTED_COMBINATIONS = [
    {"dataset_id": "cicids2017", "task": "binary"},
    {"dataset_id": "unsw-nb15", "task": "binary"},
    {"dataset_id": "unsw-nb15", "task": "multiclass"},
]


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------

class PredictRequest(BaseModel):
    features: dict[str, Any] = Field(..., description="Feature values keyed by column name.")
    dataset_id: str
    task: str = "binary"


class PredictBatchRequest(BaseModel):
    features_list: list[dict[str, Any]] = Field(..., min_length=1, max_length=1000)
    dataset_id: str
    task: str = "binary"


class AnalyzeRequest(BaseModel):
    features: dict[str, Any] = Field(..., description="Flow features keyed by column name.")
    dataset_id: str
    task: str = "binary"
    all_features: list[dict[str, Any]] | None = Field(
        default=None, description="Optional batch context for connection-pattern detection."
    )


class AnalyzeBatchRequest(BaseModel):
    features_list: list[dict[str, Any]] = Field(..., min_length=1, max_length=1000)
    dataset_id: str
    task: str = "binary"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _validate_combination(dataset_id: str, task: str) -> None:
    combo = (dataset_id, task)
    if not any(c["dataset_id"] == dataset_id and c["task"] == task for c in SUPPORTED_COMBINATIONS):
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported dataset/task combination: {dataset_id!r}/{task!r}.",
        )


def _expected_columns(dataset_id: str, task: str) -> list[str]:
    if dataset_id == "cicids2017":
        if task != "binary":
            raise HTTPException(status_code=400, detail="CICIDS2017 supports binary classification only.")
        return list(CICIDS_FEATURE_COLUMNS)
    if dataset_id == "unsw-nb15":
        if task not in ("binary", "multiclass"):
            raise HTTPException(status_code=400, detail="UNSW-NB15 supports binary and multiclass tasks.")
        return list(UNSW_FEATURE_COLUMNS)
    raise HTTPException(status_code=400, detail=f"Unknown dataset_id: {dataset_id!r}")


def _run_candidates() -> list[dict[str, Any]]:
    """Read training-history JSONL index and return completed runs."""
    runs = read_run_history(settings=get_ai_detection_settings())
    return [r for r in runs if r.get("status") == "completed"]


def _all_run_records() -> list[dict[str, Any]]:
    """Read all completed run records from per-run JSON files (source of
    truth for algorithm results), falling back to the JSONL index for any
    run not present as a JSON file."""
    from pathlib import Path

    settings = get_ai_detection_settings()
    history_dir = Path(settings.history_dir)
    records: dict[str, dict[str, Any]] = {}

    # Per-run JSON files carry complete per-algorithm results.
    if history_dir.exists():
        for path in history_dir.glob("*.json"):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            if record.get("status") != "completed":
                continue
            run_id = record.get("run_id")
            if run_id:
                records[run_id] = record

    # JSONL index for any runs not present as JSON files.
    for record in _run_candidates():
        run_id = record.get("run_id")
        if run_id and run_id not in records:
            records[run_id] = record

    return list(records.values())


def _best_run_for(dataset_id: str, task: str) -> dict[str, Any] | None:
    """Pick the consolidated run (most results) then most recent for a dataset/task."""
    candidates = [
        r for r in _all_run_records()
        if r.get("dataset_id") == dataset_id and r.get("target_type") == task
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda r: (len(r.get("results") or []), r.get("run_id") or ""), reverse=True)
    return candidates[0]


def _performance_comparison() -> dict[str, Any]:
    """Build per-dataset/task performance comparison from training history."""
    combos = [
        ("cicids2017", "binary"),
        ("unsw-nb15", "binary"),
        ("unsw-nb15", "multiclass"),
    ]
    sections: list[dict[str, Any]] = []
    for dataset_id, task in combos:
        run = _best_run_for(dataset_id, task)
        algorithms: list[dict[str, Any]] = []
        selected_algorithm = None
        if run is not None:
            selected_algorithm = run.get("selected_model")
            for result in run.get("results") or []:
                metrics = {
                    "algorithm": result.get("algorithm"),
                    "status": result.get("status"),
                    "selected": bool(result.get("selected")),
                    "validation_metrics": result.get("validation_metrics"),
                    "test_metrics": result.get("test_metrics"),
                }
                algorithms.append(metrics)
        sections.append(
            {
                "dataset_id": dataset_id,
                "task": task,
                "run_id": run.get("run_id") if run else None,
                "selected_algorithm": selected_algorithm,
                "available": run is not None,
                "algorithms": algorithms,
            }
        )
    return {"combinations": sections}


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.get("/schema")
def get_schema(user: CurrentUser = Depends(VIEW)):
    """Feature schemas, supported combinations, and algorithm display names."""
    return {
        "datasets": {
            "cicids2017": {
                "display_name": "CICIDS2017",
                "tasks": ["binary"],
                "feature_columns": list(CICIDS_FEATURE_COLUMNS),
                "categorical_columns": [],
                "binary_labels": {"0": "BENIGN", "1": "ATTACK"},
                "experimental": True,
                "note": "CICIDS2017 model is experimental (held-out test attack recall ~0.1322).",
            },
            "unsw-nb15": {
                "display_name": "UNSW-NB15",
                "tasks": ["binary", "multiclass"],
                "feature_columns": list(UNSW_FEATURE_COLUMNS),
                "categorical_columns": ["proto", "service", "state"],
                "binary_labels": {"0": "Normal", "1": "Attack"},
                "multiclass_labels": UNSW_ATTACK_CATEGORIES,
                "experimental": False,
                "note": "UNSW-NB15 binary/multiclass models are validated (see model status).",
            },
        },
        "supported_combinations": SUPPORTED_COMBINATIONS,
        "algorithms": {
            "logistic_regression": "Logistic Regression",
            "decision_tree": "Decision Tree",
            "random_forest": "Random Forest",
            "knn": "K-Nearest Neighbors (KNN)",
            "gradient_boosting": "Gradient Boosting",
        },
    }


@router.get("/models")
def get_models(user: CurrentUser = Depends(VIEW)):
    """Model status and performance comparison from Phase 2 training history."""
    statuses = _build_model_status(get_ai_detection_settings())
    comparison = _performance_comparison()
    return {
        "statuses": statuses,
        "comparison": comparison,
        "note": "Validation metrics are not live prediction accuracy. Test metrics are held-out results.",
    }


@router.get("/models/{key}")
def get_model_by_key(key: str, user: CurrentUser = Depends(VIEW)):
    """Status/performance for one dataset/task key like 'unsw-nb15/binary'."""
    dataset_id, _, task = key.partition("/")
    statuses = _build_model_status(get_ai_detection_settings())
    entry = statuses.get(key)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"No model found for {key!r}.")
    run = _best_run_for(dataset_id, task)
    algorithms = []
    if run is not None:
        for result in run.get("results") or []:
            algorithms.append(
                {
                    "algorithm": result.get("algorithm"),
                    "selected": bool(result.get("selected")),
                    "validation_metrics": result.get("validation_metrics"),
                    "test_metrics": result.get("test_metrics"),
                }
            )
    entry["comparison_algorithms"] = algorithms
    entry["run_id"] = run.get("run_id") if run else entry.get("model_run_id")
    return entry


@router.post("/predict")
def predict(payload: PredictRequest, user: CurrentUser = Depends(VIEW)):
    _validate_combination(payload.dataset_id, payload.task)
    service = PredictionService()
    result = service.predict(payload.features, payload.dataset_id, task=payload.task)
    return _prediction_to_dict(result)


@router.post("/predict/batch")
def predict_batch(payload: PredictBatchRequest, user: CurrentUser = Depends(VIEW)):
    _validate_combination(payload.dataset_id, payload.task)
    service = PredictionService()
    batch = service.predict_batch(payload.features_list, payload.dataset_id, task=payload.task)
    return {
        "total_records": batch.total_records,
        "successful": batch.successful,
        "failed": batch.failed,
        "results": [_prediction_to_dict(r) for r in batch.results],
    }


def _prediction_to_dict(result) -> dict[str, Any]:
    data = {
        "prediction_id": result.prediction_id,
        "dataset_id": result.dataset_id,
        "task": result.task,
        "predicted_class": result.predicted_class,
        "predicted_label": result.predicted_label,
        "class_probabilities": result.class_probabilities,
        "confidence": result.confidence,
        "model_algorithm": result.model_algorithm,
        "model_run_id": result.model_run_id,
        "timestamp": result.timestamp,
        "experimental": result.experimental,
        "limitations": result.limitations,
        "evidence": result.evidence,
        "error": result.error,
    }
    return data


@router.get("/predictions")
def get_predictions(
    dataset_id: str | None = Query(default=None),
    task: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    user: CurrentUser = Depends(VIEW),
):
    history = PredictionHistory()
    records = history.list(dataset_id=dataset_id, task=task)
    if search:
        needle = search.lower()
        records = [
            r for r in records
            if needle in json_dump(r).lower()
        ]
    return {"total": len(records), "records": records[:limit]}


def json_dump(obj: Any) -> str:
    import json
    return json.dumps(obj, default=str)


@router.get("/predictions/{prediction_id}")
def get_prediction(prediction_id: str, user: CurrentUser = Depends(VIEW)):
    record = PredictionHistory().get(prediction_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Prediction not found.")
    return record


@router.post("/analyze")
def analyze(payload: AnalyzeRequest, user: CurrentUser = Depends(VIEW)):
    _validate_combination(payload.dataset_id, payload.task)
    result = analyze_flow(
        payload.features,
        dataset_id=payload.dataset_id,
        task=payload.task,
        all_features=payload.all_features,
    )
    return _behavior_to_dict(result)


@router.post("/analyze/batch")
def analyze_batch(payload: AnalyzeBatchRequest, user: CurrentUser = Depends(VIEW)):
    _validate_combination(payload.dataset_id, payload.task)
    results = analyze_flows(payload.features_list, dataset_id=payload.dataset_id, task=payload.task)
    return {
        "total_records": len(results),
        "results": [_behavior_to_dict(r) for r in results],
    }


def _behavior_to_dict(result) -> dict[str, Any]:
    return {
        "behavior_category": result.behavior_category,
        "risk_level": result.risk_level,
        "evidence": result.evidence,
        "explanation": result.explanation,
        "dataset_used": result.dataset_used,
        "model_used": result.model_used,
        "confidence": result.confidence,
        "probability": result.probability,
        "ml_prediction": result.ml_prediction,
        "rule_based_observations": result.rule_based_observations,
        "limitations": result.limitations,
        "analyzed_at": result.analyzed_at,
    }
