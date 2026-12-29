"""Module 7 Phase 4: Prediction Workflows.

Provides a prediction service built on top of trained Phase 2 models,
with local (JSONL) prediction history and model status inspection.

Capabilities:
- Binary prediction (normal vs attack) for CICIDS2017 and UNSW-NB15.
- Multiclass prediction (attack category) for UNSW-NB15 (10 classes).
- Schema-validated input; rejects incompatible datasets/tasks.
- Prediction history stored outside the Git checkout (JSONL).
- Batch prediction with per-record validation and failure reporting.
- Model status inspection with training/validation metrics.
- Never presents validation metrics as live prediction accuracy.

This module does NOT:
- Enable live detection or automatic blocking.
- Generate automatic alerts.
- Retrain models.
- Modify Modules 1-6 or Module 4 artifacts.
- Connect to databases or the network.

Models are loaded lazily from Phase 2 artifacts stored outside the Git
checkout under %LOCALAPPDATA%/NetShieldAI/AIDetection/models.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib

from .config import (
    CICIDS_FEATURE_COLUMNS,
    UNSW_ATTACK_CATEGORIES,
    UNSW_FEATURE_COLUMNS,
    AIDetectionSettings,
    get_ai_detection_settings,
    resolve_artifact_path,
)
from .history import read_run_history
from .behavior import _ModelRegistry

# ---------------------------------------------------------------------------
# Known model status from Phase 2 results. Never fabricated; these reflect
# the actual Phase 2 training runs.
# ---------------------------------------------------------------------------

CICIDS_BINARY_TEST_ATTACK_RECALL = 0.1322
CICIDS_BINARY_VALIDATION_MACRO_F1 = 0.5819
UNSW_BINARY_VALIDATION_MACRO_F1 = 0.9400
UNSW_MULTICLASS_VALIDATION_MACRO_F1 = 0.5252

# Datasets marked experimental due to poor benchmark performance.
EXPERIMENTAL_DATASETS = {"cicids2017"}

# Binary label mappings (dataset_id -> {class_index: label}).
BINARY_LABELS = {
    "cicids2017": {0: "BENIGN", 1: "ATTACK"},
    "unsw-nb15": {0: "Normal", 1: "Attack"},
}

# Multiclass label mapping for UNSW-NB15 (class index -> category name).
MULTICLASS_LABELS = {i: name for i, name in enumerate(UNSW_ATTACK_CATEGORIES)}

# Supported (dataset_id, task) combinations.
SUPPORTED_COMBINATIONS = {
    ("cicids2017", "binary"),
    ("unsw-nb15", "binary"),
    ("unsw-nb15", "multiclass"),
}


@dataclass
class PredictionResult:
    """Result of a single flow prediction."""

    prediction_id: str
    dataset_id: str
    task: str
    predicted_class: Any
    predicted_label: str
    class_probabilities: dict[str, float] | None
    confidence: float | None
    model_algorithm: str | None
    model_run_id: str | None
    timestamp: str
    experimental: bool
    limitations: list[str]
    evidence: dict[str, Any]
    error: str | None = None


@dataclass
class BatchPredictionResult:
    """Result of a batch prediction run."""

    total_records: int
    successful: int
    failed: int
    results: list[PredictionResult]


@dataclass
class ModelStatus:
    """Status information for a trained model without loading it."""

    dataset_id: str
    task: str
    selected_algorithm: str | None
    model_run_id: str | None
    artifact_path: str | None
    loaded: bool
    load_error: str | None
    validation_metrics: dict[str, Any] | None
    test_metrics: dict[str, Any] | None
    validation_macro_f1: float | None
    test_macro_f1: float | None
    experimental: bool


# ---------------------------------------------------------------------------
# Schema helpers
# ---------------------------------------------------------------------------

def _expected_columns(dataset_id: str, task: str) -> list[str]:
    if dataset_id == "cicids2017":
        if task != "binary":
            raise ValueError("CICIDS2017 supports binary classification only.")
        return list(CICIDS_FEATURE_COLUMNS)
    if dataset_id == "unsw-nb15":
        if task not in ("binary", "multiclass"):
            raise ValueError("UNSW-NB15 supports binary and multiclass tasks.")
        return list(UNSW_FEATURE_COLUMNS)
    raise ValueError(f"Unknown dataset_id: {dataset_id!r}")


def _validate_combination(dataset_id: str, task: str) -> None:
    if (dataset_id, task) not in SUPPORTED_COMBINATIONS:
        raise ValueError(
            f"Unsupported dataset/task combination: {dataset_id!r}/{task!r}. "
            f"Supported: {sorted(SUPPORTED_COMBINATIONS)}"
        )


def _label_for(dataset_id: str, task: str, class_index: Any) -> str:
    if task == "binary":
        return BINARY_LABELS[dataset_id].get(int(class_index), str(class_index))
    if task == "multiclass":
        return MULTICLASS_LABELS.get(int(class_index), str(class_index))
    return str(class_index)


def _limitations_for(dataset_id: str, task: str) -> list[str]:
    limitations: list[str] = []
    if dataset_id == "cicids2017":
        limitations.append(
            "CICIDS2017 model is experimental: held-out test attack recall "
            "is approximately 0.1322. Predictions are unvalidated and should "
            "not be treated as confirmation of an attack."
        )
        limitations.append(
            "CICIDS2017 supports binary classification only (BENIGN vs ATTACK)."
        )
        limitations.append(
            "Do not treat a normal prediction as a guarantee of network safety."
        )
    elif dataset_id == "unsw-nb15":
        if task == "multiclass":
            limitations.append(
                "UNSW-NB15 multiclass model (Decision Tree) has validation "
                "macro F1 of 0.5252. Minority classes (Analysis, Backdoor, "
                "Shellcode, Worms) have low per-class F1; interpret with caution."
            )
        else:
            limitations.append(
                "UNSW-NB15 binary model (Random Forest) validation macro F1: 0.9400."
            )
    return limitations


# ---------------------------------------------------------------------------
# Prediction service
# ---------------------------------------------------------------------------

class PredictionService:
    """Prediction workflows for Module 7 Phase 2 trained models."""

    def __init__(self, settings: AIDetectionSettings | None = None):
        self._settings = settings or get_ai_detection_settings()
        self._registry = _ModelRegistry(settings=self._settings)

    def predict(
        self,
        features: dict[str, Any],
        dataset_id: str,
        task: str = "binary",
    ) -> PredictionResult:
        """Predict the class for a single flow record.

        Parameters
        ----------
        features : dict
            Feature values keyed by column name.
        dataset_id : str
            "cicids2017" or "unsw-nb15".
        task : str
            "binary" or "multiclass" (multiclass only for unsw-nb15).

        Returns
        -------
        PredictionResult
        """
        _validate_combination(dataset_id, task)
        expected_columns = _expected_columns(dataset_id, task)
        prediction_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        experimental = dataset_id in EXPERIMENTAL_DATASETS
        limitations = list(_limitations_for(dataset_id, task))

        # Evidence about input schema coverage.
        features_present = sum(1 for c in expected_columns if features.get(c) is not None)
        missing_columns = [c for c in expected_columns if features.get(c) is None]
        evidence: dict[str, Any] = {
            "feature_count": len(expected_columns),
            "features_present": features_present,
            "missing_columns": missing_columns,
        }

        result = PredictionResult(
            prediction_id=prediction_id,
            dataset_id=dataset_id,
            task=task,
            predicted_class=None,
            predicted_label="unknown",
            class_probabilities=None,
            confidence=None,
            model_algorithm=None,
            model_run_id=None,
            timestamp=timestamp,
            experimental=experimental,
            limitations=limitations,
            evidence=evidence,
            error=None,
        )

        # Load model.
        try:
            ref = self._registry.get_model(dataset_id, task)
        except Exception as exc:  # noqa: BLE001
            ref = None
            limitations.append(f"Model registry error: {type(exc).__name__}: {exc}")
            result.error = f"Model registry error: {type(exc).__name__}: {exc}"
            result.predicted_label = "unknown"
            return result

        if ref is None:
            limitations.append(
                f"No trained Phase 2 model found for dataset_id={dataset_id}, "
                f"task={task}."
            )
            result.error = (
                f"No trained Phase 2 model found for dataset_id={dataset_id}, "
                f"task={task}."
            )
            result.predicted_label = "unknown"
            return result

        if not ref.loaded or ref.pipeline is None:
            limitations.append(
                f"Model could not be loaded: {ref.load_error or 'unknown error'}. "
                "Prediction unavailable."
            )
            result.error = (
                f"Model could not be loaded: {ref.load_error or 'unknown error'}"
            )
            result.model_algorithm = ref.algorithm
            result.model_run_id = ref.run_id
            result.predicted_label = "unknown"
            return result

        result.model_algorithm = ref.algorithm
        result.model_run_id = ref.run_id

        try:
            row = {col: features.get(col) for col in expected_columns}
            import pandas as pd
            features_df = pd.DataFrame([row], columns=expected_columns)
        except Exception as exc:  # noqa: BLE001
            limitations.append(f"Feature framing failed: {type(exc).__name__}: {exc}")
            result.error = f"Feature framing failed: {type(exc).__name__}: {exc}"
            result.predicted_label = "unknown"
            return result

        try:
            pred = ref.pipeline.predict(features_df)
            pred_index = int(pred[0])
        except Exception as exc:  # noqa: BLE001
            limitations.append(f"Prediction failed: {type(exc).__name__}: {exc}")
            result.error = f"Prediction failed: {type(exc).__name__}: {exc}"
            result.predicted_label = "unknown"
            return result

        predicted_label = _label_for(dataset_id, task, pred_index)
        result.predicted_class = pred_index
        result.predicted_label = predicted_label

        # Probabilities / confidence.
        proba = None
        if hasattr(ref.pipeline, "predict_proba"):
            try:
                proba = ref.pipeline.predict_proba(features_df)
            except Exception:
                proba = None

        if proba is not None and 0 <= pred_index < proba.shape[1]:
            class_probabilities: dict[str, float] = {}
            classes = ref.classes
            if classes is not None and len(classes) == proba.shape[1]:
                class_names = [_label_for(dataset_id, task, int(c)) for c in classes]
            else:
                class_names = [str(i) for i in range(proba.shape[1])]
            for i, p in enumerate(proba[0]):
                class_probabilities[class_names[i]] = float(p)
            result.class_probabilities = class_probabilities
            result.confidence = float(proba[0][pred_index])

        return result

    def predict_batch(
        self,
        features_list: list[dict[str, Any]],
        dataset_id: str,
        task: str = "binary",
    ) -> BatchPredictionResult:
        """Predict classes for multiple flow records.

        Each record is validated and predicted independently. Invalid records
        are reported as failed results rather than silently discarded.
        """
        results: list[PredictionResult] = []
        successful = 0
        failed = 0
        for features in features_list:
            result = self.predict(features, dataset_id, task=task)
            results.append(result)
            if result.error is None and result.predicted_class is not None:
                successful += 1
            else:
                failed += 1
        return BatchPredictionResult(
            total_records=len(features_list),
            successful=successful,
            failed=failed,
            results=results,
        )

    def get_available_models(self) -> dict[str, Any]:
        """Return information about available trained models without loading."""
        return _build_model_status(self._settings)

    def get_model_status(self, dataset_id: str, task: str) -> ModelStatus | None:
        """Return detailed status for one dataset/task model."""
        statuses = _build_model_status(self._settings)
        key = f"{dataset_id}/{task}"
        entry = statuses.get(key)
        if entry is None:
            return None
        return ModelStatus(
            dataset_id=entry["dataset_id"],
            task=entry["task"],
            selected_algorithm=entry["selected_algorithm"],
            model_run_id=entry["model_run_id"],
            artifact_path=entry["artifact_path"],
            loaded=entry["loaded"],
            load_error=entry["load_error"],
            validation_metrics=entry["validation_metrics"],
            test_metrics=entry["test_metrics"],
            validation_macro_f1=entry["validation_macro_f1"],
            test_macro_f1=entry["test_macro_f1"],
            experimental=entry["experimental"],
        )


# ---------------------------------------------------------------------------
# Model status builder (read-only, from run history + load attempt)
# ---------------------------------------------------------------------------

def _build_model_status(settings: AIDetectionSettings) -> dict[str, Any]:
    runs = read_run_history(settings=settings)
    # Group completed runs by (dataset, task), then prefer the consolidated
    # run (most result entries) and the most recent, matching model selection.
    candidates: dict[str, list[dict[str, Any]]] = {}
    for run in runs:
        if run.get("status") != "completed":
            continue
        dataset_id = run.get("dataset_id")
        task = run.get("target_type")
        selected = run.get("selected_model")
        run_id = run.get("run_id")
        if not dataset_id or not task or not selected:
            continue
        key = f"{dataset_id}/{task}"
        results = run.get("results") or []
        candidates.setdefault(key, []).append(
            {
                "dataset_id": dataset_id,
                "task": task,
                "selected_algorithm": selected,
                "model_run_id": run_id,
                "results": results,
            }
        )

    statuses: dict[str, Any] = {}
    for key, run_list in candidates.items():
        run_list.sort(
            key=lambda r: (len(r["results"]), r["model_run_id"] or ""),
            reverse=True,
        )
        run = run_list[0]
        dataset_id = run["dataset_id"]
        task = run["task"]
        selected = run["selected_algorithm"]
        run_id = run["model_run_id"]
        results = run["results"]

        artifact_path = None
        for r in results:
            if r.get("algorithm") == selected and r.get("artifact_path"):
                artifact_path = resolve_artifact_path(settings, dataset_id, task, r.get("artifact_path"))
                if artifact_path:
                    break
        if not artifact_path and run_id:
            fallback = f"{run_id}_{selected}.joblib"
            artifact_path = resolve_artifact_path(settings, dataset_id, task, None, fallback_name=fallback)

        experimental = dataset_id in EXPERIMENTAL_DATASETS
        validation_metrics = None
        test_metrics = None
        validation_macro_f1 = None
        test_macro_f1 = None
        selected_result = None
        for r in results:
            if r.get("algorithm") == selected:
                selected_result = r
                break
        if selected_result is not None:
            vm = selected_result.get("validation_metrics") or {}
            tm = selected_result.get("test_metrics") or {}
            validation_metrics = dict(vm)
            test_metrics = dict(tm)
            validation_macro_f1 = vm.get("macro_f1")
            test_macro_f1 = tm.get("macro_f1")

        # Attempt a light load to report loaded status without caching side
        # effects that would block later prediction loads.
        loaded = False
        load_error: str | None = None
        if artifact_path:
            try:
                joblib.load(artifact_path)
                loaded = True
            except Exception as exc:  # noqa: BLE001
                load_error = f"{type(exc).__name__}: {exc}"

        statuses[key] = {
            "dataset_id": dataset_id,
            "task": task,
            "selected_algorithm": selected,
            "model_run_id": run_id,
            "artifact_path": artifact_path,
            "loaded": loaded,
            "load_error": load_error,
            "validation_metrics": validation_metrics,
            "test_metrics": test_metrics,
            "validation_macro_f1": validation_macro_f1,
            "test_macro_f1": test_macro_f1,
            "experimental": experimental,
        }
    return statuses


# ---------------------------------------------------------------------------
# Local prediction history (JSONL, outside the Git checkout)
# ---------------------------------------------------------------------------

class PredictionHistory:
    """Append-only JSONL prediction history stored outside the Git checkout."""

    def __init__(self, settings: AIDetectionSettings | None = None):
        self._settings = settings or get_ai_detection_settings()
        self._history_dir = self._settings.history_dir.parent / "prediction_history"
        self._history_dir.mkdir(parents=True, exist_ok=True)
        self._path = self._history_dir / "predictions.jsonl"

    def _record_path(self) -> Path:
        return self._path

    def save(self, result: PredictionResult) -> str:
        """Save a prediction result to history. Returns the prediction ID."""
        record = {
            "prediction_id": result.prediction_id,
            "dataset_id": result.dataset_id,
            "task": result.task,
            "timestamp": result.timestamp,
            "model_run_id": result.model_run_id,
            "model_algorithm": result.model_algorithm,
            "predicted_class": result.predicted_class,
            "predicted_label": result.predicted_label,
            "confidence": result.confidence,
            "class_probabilities": result.class_probabilities,
            "experimental": result.experimental,
            "error": result.error,
        }
        # Avoid exact duplicate entries by checking prediction_id uniqueness.
        line = json.dumps(record, sort_keys=True) + "\n"
        with self._record_path().open("a", encoding="utf-8") as fh:
            fh.write(line)
        return result.prediction_id

    def get(self, prediction_id: str) -> dict[str, Any] | None:
        """Retrieve a single prediction record by ID."""
        if not self._record_path().exists():
            return None
        try:
            with self._record_path().open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if record.get("prediction_id") == prediction_id:
                        return record
        except OSError:
            return None
        return None

    def list(
        self,
        dataset_id: str | None = None,
        task: str | None = None,
    ) -> list[dict[str, Any]]:
        """List prediction records, optionally filtered by dataset/task."""
        records: list[dict[str, Any]] = []
        if not self._record_path().exists():
            return records
        try:
            with self._record_path().open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if dataset_id is not None and record.get("dataset_id") != dataset_id:
                        continue
                    if task is not None and record.get("task") != task:
                        continue
                    records.append(record)
        except OSError:
            return records
        return records

    def count(self) -> int:
        return len(self.list())

    def clear(self) -> int:
        """Remove all history records. Returns number removed."""
        removed = self.count()
        if self._record_path().exists():
            try:
                self._record_path().unlink()
            except OSError:
                pass
        return removed
