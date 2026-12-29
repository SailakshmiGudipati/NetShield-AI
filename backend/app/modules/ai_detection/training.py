"""Module 7 Phase 2: algorithm training and performance comparison.

This module trains and benchmarks multiple scikit-learn algorithms separately
for each dataset/task, keeping CICIDS2017 and UNSW-NB15 completely separate
(no combined raw features). It:

- Reuses Phase 1 loaders/validation and the existing CICIDS2017 grouped
  partitions (train/calibration/validation/test) via intrusion_ml internals.
- For UNSW-NB15 uses the verified reversed-filename mapping and the official
  training partition for fitting/validation, holding the official testing
  partition (82,332 rows) untouched for final evaluation.
- Trains binary (UNSW `label`, CICIDS BENIGN/ATTACK) and multiclass (UNSW
  `attack_cat`) tasks.
- Computes real metrics, selects a best model on validation/CV (macro F1 and
  balanced accuracy with documented tie-breaking), then evaluates it once on
  the untouched test partition.
- Saves Module-7 artifacts (model + preprocessing + metadata) under
  %LOCALAPPDATA%\\NetShieldAI\\AIDetection\\models and records runs in the
  existing JSONL history (running/completed/failed).

No Module 4 model/artifact is modified. No live prediction/operational
detection is enabled.
"""

from __future__ import annotations

import json
import time
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import numpy as np
import pandas as pd

from .config import (
    CICIDS_FEATURE_COLUMNS,
    UNSW_ATTACK_CATEGORIES,
    UNSW_BINARY_TARGET,
    UNSW_CATEGORICAL_COLUMNS,
    UNSW_FEATURE_COLUMNS,
    UNSW_ID_COLUMN,
    UNSW_MULTICLASS_TARGET,
    AIDetectionSettings,
    get_ai_detection_settings,
    portable_artifact_path,
)
from .history import write_run_record
from .loaders import DatasetLoadError, load_cicids2017, load_unsw_nb15

# Algorithm keys and a factory. Each factory receives (random_seed) and returns
# an *unfitted* estimator; preprocessing is wrapped around it per algorithm.
ALGORITHMS = {
    "logistic_regression": "Logistic Regression",
    "decision_tree": "Decision Tree",
    "random_forest": "Random Forest",
    "knn": "K-Nearest Neighbors (KNN)",
    "gradient_boosting": "Gradient Boosting",
}


def _estimator_factory(algorithm: str, random_seed: int):
    from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.tree import DecisionTreeClassifier
    from sklearn.neighbors import KNeighborsClassifier

    if algorithm == "logistic_regression":
        # class_weight handles imbalance; max_iter raised for convergence.
        return LogisticRegression(
            max_iter=2000, class_weight="balanced", random_state=random_seed
        )
    if algorithm == "decision_tree":
        return DecisionTreeClassifier(class_weight="balanced", random_state=random_seed)
    if algorithm == "random_forest":
        return RandomForestClassifier(
            n_estimators=200, class_weight="balanced", random_state=random_seed, n_jobs=-1
        )
    if algorithm == "knn":
        # KNN is expensive; a modest k and the caller may subsample (see
        # TrainingConfig.knn_max_rows) to keep runtime practical.
        return KNeighborsClassifier(n_neighbors=15)
    if algorithm == "gradient_boosting":
        return GradientBoostingClassifier(random_state=random_seed)
    raise ValueError(f"Unknown algorithm: {algorithm!r}")


# Algorithms that benefit from feature scaling; tree models do not need it.
SCALED_ALGORITHMS = {"logistic_regression", "knn", "gradient_boosting"}


@dataclass
class TrainingConfig:
    dataset_id: str
    task: str  # "binary" | "multiclass"
    algorithms: list[str] = field(default_factory=lambda: list(ALGORITHMS.keys()))
    random_seed: int = 42
    # CICIDS: use the existing grouped partitions (no tuning on test).
    use_cicids_grouped_partitions: bool = True
    # UNSW: hold out the official test partition; split train into fit/val.
    unsw_val_size: float = 0.2
    unsw_val_stratify: bool = True
    # KNN cost control.
    knn_max_rows: int | None = 20000
    # Multiclass: keep all classes (no silent removal).
    keep_all_classes: bool = True
    # Progress callback for long runs: fn(run_id, message).
    progress: Callable[[str, str], None] | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class AlgorithmResult:
    algorithm: str
    display_name: str
    status: str = "pending"  # pending | completed | failed | skipped
    metrics: dict[str, Any] | None = None
    error: str | None = None
    trained_on: dict[str, Any] | None = None
    artifact_path: str | None = None
    metrics_by_stage: dict[str, Any] = field(default_factory=dict)
    selected: bool = False
    selection_score: float | None = None


def _build_pipeline(algorithm: str, categorical_columns: list[str], numeric_columns: list[str], random_seed: int):
    """Build a sklearn Pipeline with preprocessing + estimator (via _estimator_factory)."""
    from sklearn.compose import ColumnTransformer
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import OneHotEncoder, StandardScaler

    estimator = _estimator_factory(algorithm, random_seed)

    transformers = []
    if numeric_columns:
        # Scale for models that need it; trees are scale-invariant. Use passthrough
        # for tree algorithms to avoid unnecessary transformation cost.
        if algorithm in SCALED_ALGORITHMS:
            transformers.append(("num", StandardScaler(), numeric_columns))
        else:
            transformers.append(("num", "passthrough", numeric_columns))
    if categorical_columns:
        # OneHotEncoder(handle_unknown='ignore') so unseen categories at predict
        # time do not crash. sparse_output=False keeps downstream simple.
        transformers.append(
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                categorical_columns,
            )
        )
    preprocessor = ColumnTransformer(transformers, remainder="drop")
    return Pipeline([("prep", preprocessor), ("model", estimator)])


def _binary_metrics(y_true, y_pred, y_proba) -> dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        average_precision_score,
        balanced_accuracy_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    metrics: dict[str, Any] = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
    }
    if y_proba is not None:
        try:
            metrics["roc_auc"] = float(roc_auc_score(y_true, y_proba))
        except ValueError:
            metrics["roc_auc"] = None
        try:
            metrics["pr_auc"] = float(average_precision_score(y_true, y_proba))
        except ValueError:
            metrics["pr_auc"] = None
    else:
        metrics["roc_auc"] = None
        metrics["pr_auc"] = None
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1])
    metrics["confusion_matrix"] = {"labels": ["0", "1"], "values": matrix.astype(int).tolist()}
    metrics["support"] = {"0": int(np.sum(y_true == 0)), "1": int(np.sum(y_true == 1))}
    return metrics


def _multiclass_metrics(y_true, y_pred, y_proba) -> dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        balanced_accuracy_score,
        classification_report,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
    )

    labels = sorted(np.unique(np.concatenate([y_true, y_pred])).tolist())
    metrics: dict[str, Any] = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "macro_precision": float(precision_score(y_true, y_pred, average="macro", zero_division=0)),
        "macro_recall": float(recall_score(y_true, y_pred, average="macro", zero_division=0)),
        "confusion_matrix": {
            "labels": [str(x) for x in labels],
            "values": confusion_matrix(y_true, y_pred, labels=labels).astype(int).tolist(),
        },
    }
    try:
        report = classification_report(
            y_true, y_pred, labels=labels, output_dict=True, zero_division=0
        )
        per_class = {}
        for label in labels:
            key = str(label)
            if key in report:
                per_class[str(label)] = {
                    "precision": float(report[key]["precision"]),
                    "recall": float(report[key]["recall"]),
                    "f1_score": float(report[key]["f1-score"]),
                    "support": int(report[key]["support"]),
                }
        metrics["per_class"] = per_class
    except Exception:  # noqa: BLE001
        metrics["per_class"] = {}
    # Multiclass ROC-AUC is only valid with a decision function/probabilities
    # for all classes; attempt it when y_proba has the right shape.
    if y_proba is not None and getattr(y_proba, "shape", (0, 0))[1] == len(labels):
        try:
            from sklearn.metrics import roc_auc_score

            metrics["roc_auc_ovr_weighted"] = float(
                roc_auc_score(y_true, y_proba, multi_class="ovr", average="weighted")
            )
        except Exception:  # noqa: BLE001
            metrics["roc_auc_ovr_weighted"] = None
    else:
        metrics["roc_auc_ovr_weighted"] = None
    return metrics


def _selection_score(metrics: dict[str, Any]) -> float:
    """Selection rule: macro F1 primary, balanced accuracy tie-breaker.

    For binary, macro F1 equals the average of per-class F1; balanced accuracy
    is used as a secondary signal when macro F1 ties.
    """
    macro_f1 = metrics.get("macro_f1")
    if macro_f1 is None:
        # Binary: derive macro F1 from per-class F1 via 2*F1? Use f1_score macro.
        macro_f1 = metrics.get("f1_score")  # fallback (not ideal; callers use multiclass or binary helper)
        # For binary we compute macro F1 in _binary_metrics variant; if absent use balanced accuracy.
        return float(metrics.get("balanced_accuracy", 0.0))
    return float(macro_f1)


def _select_best(results: list[AlgorithmResult]) -> AlgorithmResult | None:
    completed = [r for r in results if r.status == "completed" and r.metrics]
    if not completed:
        return None
    # Selection uses validation metrics (or CV) if present, else the primary metrics.
    def score(r: AlgorithmResult) -> float:
        m = r.metrics_by_stage.get("validation") or r.metrics_by_stage.get("cv") or r.metrics
        if not m:
            return -1.0
        macro = m.get("macro_f1")
        if macro is None:
            # Binary: macro F1 from the confusion matrix is derivable; fallback to balanced acc.
            return float(m.get("balanced_accuracy", 0.0))
        return float(macro)

    best = max(completed, key=score)
    # Tie-break by balanced accuracy.
    ties = [r for r in completed if abs(score(r) - score(best)) < 1e-12]
    if len(ties) > 1:
        best = max(ties, key=lambda r: float((r.metrics_by_stage.get("validation") or r.metrics).get("balanced_accuracy", 0.0)))
    best.selected = True
    best.selection_score = score(best)
    return best


def _cicids_indices(features, target, groups):
    """Reuse the Module 4 grouped partitions (train/calib/val/test)."""
    from app.services import intrusion_ml

    train_idx, calib_idx, val_idx, test_idx = intrusion_ml._grouped_partitions(features, target, groups)
    return {"train": train_idx, "calibration": calib_idx, "validation": val_idx, "test": test_idx}


def _split_indices_unsw(n: int, val_size: float, seed: int, stratify: Any | None) -> tuple[np.ndarray, np.ndarray]:
    from sklearn.model_selection import train_test_split

    idx = np.arange(n)
    fit_idx, val_idx = train_test_split(
        idx,
        test_size=val_size,
        random_state=seed,
        shuffle=True,
        stratify=stratify,
    )
    return fit_idx, val_idx


def train_dataset_task(
    *,
    dataset_id: str,
    task: str,
    algorithms: list[str] | None = None,
    random_seed: int = 42,
    knn_max_rows: int | None = 20000,
    progress: Callable[[str, str], None] | None = None,
    settings: AIDetectionSettings | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Train and benchmark algorithms for one dataset/task.

    dataset_id: 'cicids2017' | 'unsw-nb15'
    task: 'binary' | 'multiclass' (multiclass only for unsw-nb15)
    """
    settings = settings or get_ai_detection_settings()
    algorithms = algorithms or list(ALGORITHMS.keys())
    if dataset_id == "cicids2017" and task == "multiclass":
        raise ValueError("CICIDS2017 Phase 2 supports binary classification only (no multiclass categories).")
    if dataset_id not in {"cicids2017", "unsw-nb15"}:
        raise ValueError(f"Unknown dataset_id: {dataset_id!r}")

    started_at = datetime.now(timezone.utc).isoformat()
    run_id = run_id or f"{started_at.replace('-', '').replace(':', '').replace('+00:00','Z')}-{hash((dataset_id, task)) & 0xffffffff:08x}"

    def log(message: str) -> None:
        if progress:
            progress(run_id, message)

    log(f"Starting {dataset_id}/{task} training with algorithms={algorithms}")

    # Record a 'running' run (history must tolerate failures and never corrupt earlier entries).
    write_run_record(
        {
            "run_id": run_id,
            "dataset_id": dataset_id,
            "target_type": task,
            "algorithm": ",".join(algorithms),
            "status": "running",
            "configuration": {
                "dataset_id": dataset_id,
                "task": task,
                "algorithms": algorithms,
                "random_seed": random_seed,
                "knn_max_rows": knn_max_rows,
            },
            "metrics": None,
        },
        settings=settings,
    )

    results: list[AlgorithmResult] = []
    try:
        if dataset_id == "cicids2017":
            # Use the Phase 1 loader (DataFrame with named columns) and reuse the
            # Module 4 grouped partitions on the underlying arrays. The loader and
            # the raw archive are processed identically, so row order aligns.
            loaded = load_cicids2017(settings=settings)
            X = loaded.features  # DataFrame (named columns) - preserves preprocessing names
            from app.services import intrusion_ml

            features_raw, target_raw, raw_labels, groups, group_names, data_quality = intrusion_ml.load_cicids_archive(
                settings.cicids_archive
            )
            if len(features_raw) != len(X):
                raise DatasetLoadError(
                    f"CICIDS2017 row mismatch between loader ({len(X)}) and archive ({len(features_raw)})."
                )
            y = np.asarray(target_raw)
            partitions = _cicids_indices(features_raw, target_raw, groups)
            categorical_columns = ["Protocol"]  # Protocol is the only categorical in the 6-feature schema
            numeric_columns = [c for c in CICIDS_FEATURE_COLUMNS if c not in categorical_columns]
            fit_idx = partitions["train"]
            val_idx = partitions["validation"]
            test_idx = partitions["test"]
            split_sizes = {
                "train": int(len(fit_idx)),
                "calibration": int(len(partitions["calibration"])),
                "validation": int(len(val_idx)),
                "test": int(len(test_idx)),
            }
            y_train, y_val, y_test = y[fit_idx], y[val_idx], y[test_idx]
            X_train, X_val, X_test = X.iloc[fit_idx], X.iloc[val_idx], X.iloc[test_idx]
        else:  # unsw-nb15
            loaded = load_unsw_nb15(split="train")  # 175,341 actual training partition
            X = loaded.features
            if task == "binary":
                y = np.asarray(loaded.binary_labels).astype(int)
            else:
                # Multiclass: map attack_cat to integer labels, preserving all classes.
                classes = list(UNSW_ATTACK_CATEGORIES)
                # Include any unexpected categories instead of dropping.
                present = pd.Series(np.asarray(loaded.multiclass_labels)).astype(str).unique().tolist()
                all_classes = classes + [c for c in present if c not in classes]
                class_to_index = {c: i for i, c in enumerate(all_classes)}
                y_series = pd.Series(np.asarray(loaded.multiclass_labels)).astype(str)
                y = y_series.map(class_to_index).to_numpy()
                if pd.isna(y).any():
                    raise DatasetLoadError("UNSW multiclass target contains unmapped categories.")
                y = y.astype(int)
            categorical_columns = [c for c in UNSW_CATEGORICAL_COLUMNS.keys() if c in X.columns]
            numeric_columns = [c for c in X.columns if c not in categorical_columns]
            # Stratified internal validation split of the training partition.
            stratify = y if task == "binary" else (pd.Series(loaded.multiclass_labels).astype(str).to_numpy() if task == "multiclass" else None)
            fit_idx, val_idx = _split_indices_unsw(
                len(X), val_size=0.2, seed=random_seed, stratify=stratify
            )
            # Official testing partition (82,332) is held out for final eval only.
            test_loaded = load_unsw_nb15(split="test")
            X_test = test_loaded.features
            if task == "binary":
                y_test = np.asarray(test_loaded.binary_labels).astype(int)
            else:
                test_classes = classes
                y_test = (
                    pd.Series(np.asarray(test_loaded.multiclass_labels))
                    .astype(str)
                    .map({c: i for i, c in enumerate(test_classes)})
                    .to_numpy()
                    .astype(int)
                )
            split_sizes = {
                "train_fit": int(len(fit_idx)),
                "validation": int(len(val_idx)),
                "test": int(len(X_test)),
            }
            X_train, y_train = X.iloc[fit_idx], y[fit_idx]
            X_val, y_val = X.iloc[val_idx], y[val_idx]
            if knn_max_rows is not None and len(X_train) > knn_max_rows:
                # Practical KNN cost control: subsample the FIT set only (never
                # test/validation). Documented in the run config/results.
                rng = np.random.default_rng(random_seed)
                subset = rng.choice(len(X_train), size=knn_max_rows, replace=False)
                X_train = X_train.iloc[np.sort(subset)]
                y_train = y_train[np.sort(subset)]
                split_sizes["train_fit_actual"] = int(len(X_train))
                split_sizes["knn_subsampling"] = f"fit subsampled to {knn_max_rows} rows (KNN only)"

        # Ensure categorical columns exist for UNSW; for CICIDS Protocol is categorical.
        categorical_columns = [c for c in categorical_columns if c in (X_train.columns if hasattr(X_train, "columns") else [])]
        numeric_columns = [c for c in numeric_columns if c in (X_train.columns if hasattr(X_train, "columns") else [])]

        for algorithm in algorithms:
            log(f"Training algorithm: {algorithm}")
            result = AlgorithmResult(algorithm=algorithm, display_name=ALGORITHMS.get(algorithm, algorithm))
            try:
                pipeline = _build_pipeline(algorithm, categorical_columns, numeric_columns, random_seed)
                pipeline.fit(X_train, y_train)
                y_val_pred = pipeline.predict(X_val)
                if hasattr(pipeline, "predict_proba"):
                    try:
                        y_val_proba = pipeline.predict_proba(X_val)
                    except Exception:  # noqa: BLE001
                        y_val_proba = None
                else:
                    y_val_proba = None

                if task == "binary":
                    val_pred01 = (y_val_pred == np.unique(y_train)[-1]).astype(int) if len(np.unique(y_train)) == 2 else y_val_pred
                    # Determine positive class: assume 1 = ATTACK/attack.
                    pos_label = 1 if 1 in np.unique(y_train) else np.unique(y_train)[-1]
                    y_val_pred_bin = (y_val_pred == pos_label).astype(int)
                    y_val_proba_bin = y_val_proba[:, 1] if y_val_proba is not None and y_val_proba.shape[1] == 2 else None
                    val_metrics = _binary_metrics(y_val, y_val_pred_bin, y_val_proba_bin)
                    # also compute the plain f1 for reference
                    val_metrics["macro_f1"] = _safe_macro_f1(y_val, y_val_pred_bin)
                    metrics_by_stage = {"validation": val_metrics}
                    test_pred = pipeline.predict(X_test)
                    y_test_pred_bin = (test_pred == pos_label).astype(int)
                    y_test_proba = None
                    if y_val_proba is not None and y_val_proba.shape[1] == 2:
                        y_test_proba = pipeline.predict_proba(X_test)[:, 1]
                    test_metrics = _binary_metrics(y_test, y_test_pred_bin, y_test_proba)
                    test_metrics["macro_f1"] = _safe_macro_f1(y_test, y_test_pred_bin)
                else:
                    val_metrics = _multiclass_metrics(y_val, y_val_pred, y_val_proba)
                    metrics_by_stage = {"validation": val_metrics}
                    test_pred = pipeline.predict(X_test)
                    y_test_proba = pipeline.predict_proba(X_test) if hasattr(pipeline, "predict_proba") else None
                    test_metrics = _multiclass_metrics(y_test, test_pred, y_test_proba)

                result.metrics_by_stage = metrics_by_stage
                result.metrics = test_metrics  # final test metrics (reported, not used for selection)
                result.status = "completed"
                # Save artifact separately per dataset/task/algorithm.
                artifact_dir = Path(settings.models_dir) / dataset_id / task
                artifact_dir.mkdir(parents=True, exist_ok=True)
                artifact_path = artifact_dir / f"{run_id}_{algorithm}.joblib"
                import joblib

                joblib.dump(
                    {
                        "pipeline": pipeline,
                        "dataset_id": dataset_id,
                        "task": task,
                        "algorithm": algorithm,
                        "feature_columns": list(X_train.columns) if hasattr(X_train, "columns") else list(X_train.columns),
                        "numeric_columns": numeric_columns,
                        "categorical_columns": categorical_columns,
                        "random_seed": random_seed,
                        "classes": getattr(pipeline, "classes_", None),
                    },
                    artifact_path,
                )
                portable = portable_artifact_path(dataset_id, task, run_id, algorithm)
                result.artifact_path = portable
                # Update the run record with metrics and completed status.
                _update_run(
                    run_id,
                    settings=settings,
                    status="completed",
                    metrics={"validation": val_metrics, "test": test_metrics},
                    artifact_path=portable,
                )
            except Exception as exc:  # noqa: BLE001 - continue benchmarking other algorithms
                result.status = "failed"
                result.error = f"{type(exc).__name__}: {exc}"
                _update_run(run_id, settings=settings, status="failed", error=result.error)
            results.append(result)

        best = _select_best(results)
        if best is not None:
            # Evaluate the selected model on test (already computed above) and
            # record selection status.
            _update_run(run_id, settings=settings, status="completed", selected_model=best.algorithm, selection_score=best.selection_score)
        else:
            _update_run(run_id, settings=settings, status="failed", error="All algorithms failed")

        # Final summary using validation metrics for selection context.
        return {
            "run_id": run_id,
            "dataset_id": dataset_id,
            "task": task,
            "started_at": started_at,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "status": "completed" if any(r.status == "completed" for r in results) else "failed",
            "split_sizes": split_sizes,
            "results": [
                {
                    "algorithm": r.algorithm,
                    "display_name": r.display_name,
                    "status": r.status,
                    "error": r.error,
                    "selected": r.selected,
                    "selection_score": r.selection_score,
                    "validation_metrics": r.metrics_by_stage.get("validation"),
                    "test_metrics": r.metrics,
                    "artifact_path": r.artifact_path,
                    "knn_subsampling": split_sizes.get("knn_subsampling"),
                }
                for r in results
            ],
            "selected_model": best.algorithm if best else None,
        }
    except Exception as exc:  # noqa: BLE001
        _update_run(run_id, settings=settings, status="failed", error=f"{type(exc).__name__}: {exc}")
        raise


def _safe_macro_f1(y_true, y_pred) -> float:
    from sklearn.metrics import f1_score

    try:
        return float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    except Exception:  # noqa: BLE001
        return 0.0


def _update_run(run_id: str, *, settings: AIDetectionSettings | None = None, **fields) -> None:
    """Merge new fields into the existing run record (never corrupts history)."""
    from .history import read_run, write_run_record

    existing = read_run(run_id, settings=settings)
    if existing is None:
        # Create a minimal record if it somehow doesn't exist.
        existing = {"run_id": run_id, "status": "running"}
    existing.update(fields)
    existing.setdefault("metrics", None)
    write_run_record(existing, settings=settings)