"""Consolidate per-algorithm results for completed Module 7 runs WITHOUT retraining.

Loads each saved artifact and re-evaluates it on the validation and test
partitions (same loaders/splits as training), then writes a consolidated
results array into the run JSON. Measures already-trained models; does not fit.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from app.modules.ai_detection.config import UNSW_ATTACK_CATEGORIES, AIDetectionSettings, get_ai_detection_settings
from app.modules.ai_detection import training as T
from app.modules.ai_detection.loaders import load_cicids2017, load_unsw_nb15


def _binary_metrics_safe(y_true, y_pred, proba):
    return T._binary_metrics(np.asarray(y_true).astype(int), np.asarray(y_pred), proba)


def _eval_binary(pipeline, X, y):
    pred = pipeline.predict(X)
    proba = pipeline.predict_proba(X) if hasattr(pipeline, "predict_proba") else None
    proba_bin = proba[:, 1] if (proba is not None and proba.shape[1] == 2) else None
    m = T._binary_metrics(np.asarray(y).astype(int), (np.asarray(pred) == 1).astype(int), proba_bin)
    m["macro_f1"] = T._safe_macro_f1(y, (np.asarray(pred) == 1).astype(int))
    return m


def _eval_multiclass(pipeline, X, y, classes):
    pred = pipeline.predict(X)
    proba = pipeline.predict_proba(X) if hasattr(pipeline, "predict_proba") else None
    return T._multiclass_metrics(np.asarray(y), np.asarray(pred), proba)


def _unsw_arrays(settings, task):
    """Return (X, y_full, fit_idx, val_idx, X_test, y_test) matching training."""
    train_loaded = load_unsw_nb15(settings=settings, split="train")
    X_train = train_loaded.features
    if task == "binary":
        y_train = np.asarray(train_loaded.binary_labels).astype(int)
        stratify = y_train
    else:
        ym = pd.Series(np.asarray(train_loaded.multiclass_labels)).astype(str)
        classes = list(UNSW_ATTACK_CATEGORIES)
        present = ym.unique().tolist()
        all_classes = classes + [c for c in present if c not in classes]
        c2i = {c: i for i, c in enumerate(all_classes)}
        y_train = ym.map(c2i).to_numpy().astype(int)
        stratify = ym.to_numpy()
    fit_idx, val_idx = T._split_indices_unsw(len(X_train), 0.2, 42, stratify)
    test_loaded = load_unsw_nb15(settings=settings, split="test")
    X_test = test_loaded.features
    if task == "binary":
        y_test = np.asarray(test_loaded.binary_labels).astype(int)
    else:
        ym_test = pd.Series(np.asarray(test_loaded.multiclass_labels)).astype(str)
        # Map test labels using the train class set; drop unmapped with an error surfaced later.
        c2i_test = {c: i for i, c in enumerate(all_classes)}
        y_test = ym_test.map(c2i_test).to_numpy()
        if pd.isna(y_test).any():
            raise ValueError("UNSW test multiclass labels unmapped to training classes.")
        y_test = y_test.astype(int)
    return X_train, y_train, fit_idx, val_idx, X_test, y_test


def _cicids_arrays(settings):
    loaded = load_cicids2017(settings=settings)
    X = loaded.features
    y = np.asarray(loaded.binary_labels)
    from app.services import intrusion_ml

    features_raw, target_raw, raw_labels, groups, group_names, dq = intrusion_ml.load_cicids_archive(settings.cicids_archive)
    parts = T._cicids_indices(features_raw, target_raw, groups)
    return X, y, parts["train"], parts["validation"], parts["test"]


def _find_artifact(models_dir: Path, dataset: str, task: str, algo: str) -> Path | None:
    d = models_dir / dataset / task
    if not d.exists():
        return None
    matches = sorted(d.glob(f"*{algo}*.joblib"))
    return matches[0] if matches else None


def consolidate(run_id: str, settings: AIDetectionSettings | None = None) -> dict:
    settings = settings or get_ai_detection_settings()
    run_json = settings.history_dir / f"{run_id}.json"
    if not run_json.exists():
        raise FileNotFoundError(run_id)
    run = json.loads(run_json.read_text(encoding="utf-8"))
    if run.get("results"):
        return run  # already consolidated

    dataset = run["dataset_id"]
    task = run["target_type"]
    algos = [a.strip() for a in str(run.get("algorithm", "")).split(",") if a.strip()]

    results = []
    for algo in algos:
        art = _find_artifact(settings.models_dir, dataset, task, algo)
        if art is None:
            results.append({"algorithm": algo, "status": "failed", "error": "artifact not found"})
            continue
        try:
            bundle = joblib.load(art)
            pipeline = bundle["pipeline"]
            if dataset == "cicids2017":
                X, y, fit_idx, val_idx, test_idx = _cicids_arrays(settings)
                X_val, y_val = X.iloc[val_idx], y[val_idx]
                X_test, y_test = X.iloc[test_idx], y[test_idx]
            else:
                _, y_train, _, val_idx, X_test, y_test = _unsw_arrays(settings, task)
                X_train = load_unsw_nb15(settings=settings, split="train").features
                X_val, y_val = X_train.iloc[val_idx], y_train[val_idx]
            if task == "binary":
                val_metrics = _eval_binary(pipeline, X_val, y_val)
                test_metrics = _eval_binary(pipeline, X_test, y_test)
            else:
                val_metrics = _eval_multiclass(pipeline, X_val, y_val, None)
                test_metrics = _eval_multiclass(pipeline, X_test, y_test, None)
            results.append({
                "algorithm": algo,
                "status": "completed",
                "validation_metrics": val_metrics,
                "test_metrics": test_metrics,
                "artifact_path": str(art),
            })
        except Exception as exc:  # noqa: BLE001
            results.append({"algorithm": algo, "status": "failed", "error": f"{type(exc).__name__}: {exc}"})

    completed = [r for r in results if r["status"] == "completed"]
    best = None
    if completed:
        def score(r):
            m = r["validation_metrics"]
            return (float(m.get("macro_f1", 0)), float(m.get("balanced_accuracy", 0)))
        best = max(completed, key=score)
        best["selected"] = True
        best["selection_score"] = list(score(best))

    run["results"] = results
    run["selected_model"] = best["algorithm"] if best else None
    run["selection_score"] = best["selection_score"] if best else None
    run["consolidated_at"] = datetime.now(timezone.utc).isoformat()
    run_json.write_text(json.dumps(run, indent=2, default=str), encoding="utf-8")
    return run


if __name__ == "__main__":
    run_id = sys.argv[1] if len(sys.argv) > 1 else None
    if not run_id:
        print("usage: python -m app.modules.ai_detection.consolidate <run_id>")
        sys.exit(2)
    out = consolidate(run_id)
    print(json.dumps({k: out.get(k) for k in ("run_id", "status", "selected_model")}, indent=2, default=str))
    for r in out.get("results", []):
        vm = r.get("validation_metrics") or {}
        print(f"  {r['algorithm']}: {r['status']} val_macroF1={vm.get('macro_f1')} selected={r.get('selected', False)}")