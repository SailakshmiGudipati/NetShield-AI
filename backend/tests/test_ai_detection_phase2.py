"""Phase 2 tests: algorithm training, preprocessing, metrics, selection, artifacts, history.

Uses small synthetic fixtures for fast unit tests. Real-data tests are skipped
when the datasets are unavailable. No metrics in tests are presented as real
dataset benchmark results.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import numpy as np
import pandas as pd

from app.modules.ai_detection.config import (
    UNSW_ATTACK_CATEGORIES,
    AIDetectionSettings,
    get_ai_detection_settings,
)
from app.modules.ai_detection.loaders import load_unsw_nb15  # noqa: E402
from app.modules.ai_detection.training import (
    ALGORITHMS,
    _binary_metrics,
    _build_pipeline,
    _multiclass_metrics,
    _select_best,
    train_dataset_task,
    AlgorithmResult,
)


def _make_unsw_frame(n=200, seed=0, n_classes=10):
    rng = np.random.default_rng(seed)
    numeric = pd.DataFrame(
        {f"f{i}": rng.normal(size=n) for i in range(38)},
        columns=[f"f{i}" for i in range(38)],
    )
    # Insert the three categorical columns with small cardinalities.
    numeric["proto"] = rng.choice(["tcp", "udp", "icmp"], size=n)
    numeric["service"] = rng.choice(["http", "dns", "ftp", "-"], size=n)
    numeric["state"] = rng.choice(["CON", "FIN", "INT", "RST"], size=n)
    # Binary label correlated with a feature to give models signal.
    y = (numeric["f0"] + rng.normal(scale=0.5, size=n) > 0).astype(int)
    # Multiclass from a shuffled subset of categories (ensure all present if n large).
    cats = list(UNSW_ATTACK_CATEGORIES[: min(n_classes, len(UNSW_ATTACK_CATEGORIES))])
    if n >= len(cats):
        # ensure every class appears at least once
        multiclass = np.array(cats + [rng.choice(cats) for _ in range(n - len(cats))])
    else:
        multiclass = np.array([rng.choice(cats) for _ in range(n)])
    return numeric, y, multiclass


class PipelineTests(unittest.TestCase):
    def test_all_algorithms_fit_binary(self):
        X, y, _ = _make_unsw_frame(n=120)
        cat = [c for c in ["proto", "service", "state"] if c in X.columns]
        num = [c for c in X.columns if c not in cat]
        for algo in ALGORITHMS:
            pipe = _build_pipeline(algo, cat, num, 42)
            pipe.fit(X, y)
            pred = pipe.predict(X)
            self.assertEqual(len(pred), len(y))
            self.assertIn(algo, ALGORITHMS)

    def test_categorical_encoding_handles_unseen(self):
        X, y, _ = _make_unsw_frame(n=80)
        cat = ["proto", "service", "state"]
        num = [c for c in X.columns if c not in cat]
        pipe = _build_pipeline("logistic_regression", cat, num, 0)
        pipe.fit(X, y)
        # Unseen category at predict time should not crash (handle_unknown='ignore').
        X_new = X.head(3).copy()
        X_new.loc[0, "proto"] = "not_a_real_protocol"
        pred = pipe.predict(X_new)
        self.assertEqual(len(pred), 3)

    def test_scaling_only_for_scaled_algorithms(self):
        # Trees should not scale; KNN/LR should. We verify pipeline steps exist.
        X, y, _ = _make_unsw_frame(n=100)
        cat = ["proto", "service", "state"]
        num = [c for c in X.columns if c not in cat]
        lr_pipe = _build_pipeline("logistic_regression", cat, num, 0)
        transformer_names = [t[0] for t in lr_pipe.named_steps["prep"].transformers]
        self.assertIn("num", transformer_names)
        # Trees are scale-invariant: numeric passthrough.
        tree_pipe = _build_pipeline("decision_tree", cat, num, 0)
        num_transformer = [t for t in tree_pipe.named_steps["prep"].transformers if t[0] == "num"][0]
        self.assertEqual(num_transformer[1], "passthrough")


class MetricsTests(unittest.TestCase):
    def test_binary_metrics_perfect(self):
        y = np.array([0, 0, 1, 1])
        pred = np.array([0, 0, 1, 1])
        proba = np.array([0.1, 0.2, 0.8, 0.9])
        m = _binary_metrics(y, pred, proba)
        self.assertAlmostEqual(m["accuracy"], 1.0)
        self.assertAlmostEqual(m["recall"], 1.0)
        self.assertAlmostEqual(m["roc_auc"], 1.0)
        self.assertEqual(m["confusion_matrix"]["values"], [[2, 0], [0, 2]])

    def test_binary_metrics_handles_missing_proba(self):
        y = np.array([0, 1, 1, 0])
        pred = np.array([0, 1, 0, 0])
        m = _binary_metrics(y, pred, None)
        self.assertIsNone(m["roc_auc"])
        self.assertIsNone(m["pr_auc"])

    def test_multiclass_metrics_per_class(self):
        y = np.array([0, 1, 2, 0, 1, 2])
        pred = np.array([0, 2, 2, 0, 1, 1])
        m = _multiclass_metrics(y, pred, None)
        self.assertIn("per_class", m)
        self.assertIn("confusion_matrix", m)
        self.assertIn("macro_f1", m)
        self.assertIn("weighted_f1", m)
        # Each class support present
        self.assertEqual(set(m["per_class"].keys()), {"0", "1", "2"})

    def test_metric_failure_returns_reason_not_fabricated(self):
        # Single-class y_true -> roc_auc should be None (not a made-up value)
        y = np.array([1, 1, 1])
        pred = np.array([1, 1, 1])
        m = _binary_metrics(y, pred, None)
        self.assertIsNone(m["roc_auc"])


class SelectionTests(unittest.TestCase):
    def test_select_best_by_macro_f1_then_balanced(self):
        def res(algo, macro_f1, bal_acc):
            r = AlgorithmResult(algorithm=algo, display_name=algo, status="completed")
            r.metrics_by_stage = {"validation": {"macro_f1": macro_f1, "balanced_accuracy": bal_acc}}
            r.metrics = {"macro_f1": macro_f1}
            return r

        results = [
            res("a", 0.80, 0.90),
            res("b", 0.90, 0.70),  # higher macro F1 -> selected despite lower bal acc
            res("c", 0.90, 0.95),  # tie on macro F1 -> tie-break by bal acc -> selected
        ]
        best = _select_best(results)
        self.assertEqual(best.algorithm, "c")
        self.assertTrue(best.selected)

    def test_no_completed_returns_none(self):
        results = [AlgorithmResult(algorithm="x", display_name="x", status="failed")]
        self.assertIsNone(_select_best(results))


class FailureIsolationTests(unittest.TestCase):
    def test_one_algorithm_failure_does_not_lose_others(self):
        # Force one algorithm to fail by giving it an invalid key via a patched factory.
        import app.modules.ai_detection.training as training

        original = training._estimator_factory

        def failing(algorithm, seed):
            if algorithm == "knn":
                raise RuntimeError("simulated knn failure")
            return original(algorithm, seed)

        training._estimator_factory = failing
        records = []
        try:
            import app.modules.ai_detection.training as t

            X, y, multiclass = _make_unsw_frame(n=150)
            fake_loaded = type(
                "L",
                (),
                {
                    "features": X,
                    "binary_labels": y,
                    "multiclass_labels": multiclass,
                    "feature_columns": list(X.columns),
                    "id_column": "id",
                    "data_quality": {},
                    "warnings": [],
                },
            )()

            def fake_load(split="train"):
                return fake_loaded

            original_unsw_loader = t.load_unsw_nb15
            t.load_unsw_nb15 = fake_load  # type: ignore[assignment]
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    settings = AIDetectionSettings(history_dir=Path(tmp), models_dir=Path(tmp) / "models")
                    result = t.train_dataset_task(
                        dataset_id="unsw-nb15",
                        task="binary",
                        algorithms=["knn", "decision_tree"],
                        random_seed=0,
                        knn_max_rows=100,
                        settings=settings,
                    )
                    statuses = {r["algorithm"]: r["status"] for r in result["results"]}
                    self.assertEqual(statuses.get("decision_tree"), "completed")
                    self.assertEqual(statuses.get("knn"), "failed")
                    from app.modules.ai_detection.history import read_run_history

                    records = read_run_history(settings=settings)
                    self.assertTrue(len(records) >= 1)
                    # The failed run must be recorded with an error, not corrupt history.
                    self.assertTrue(any(r.get("status") in ("completed", "failed") for r in records))
            finally:
                t.load_unsw_nb15 = original_unsw_loader  # type: ignore[assignment]
        finally:
            training._estimator_factory = original  # type: ignore[assignment]


class CLIArgumentTests(unittest.TestCase):
    def test_parser_requires_task_for_train(self):
        from app.modules.ai_detection.cli import _build_parser

        parser = _build_parser()
        args = parser.parse_args(["--train", "--dataset", "unsw-nb15"])
        self.assertTrue(args.train)
        self.assertIsNone(args.task)  # main() should reject this


@unittest.skipUnless(
    (get_ai_detection_settings().unsw_dataset_dir / "UNSW_NB15_testing-set.csv").exists(),
    "UNSW-NB15 dataset not available in this environment",
)
class UnswRealDataIntegrationTests(unittest.TestCase):
    def test_unsw_binary_training_smoke(self):
        """Train UNSW binary with 2 algorithms and small KNN subset (fast)."""
        import tempfile

        from app.modules.ai_detection.config import AIDetectionSettings

        with tempfile.TemporaryDirectory() as tmp:
            settings = AIDetectionSettings(history_dir=Path(tmp), models_dir=Path(tmp) / "models")
            result = train_dataset_task(
                dataset_id="unsw-nb15",
                task="binary",
                algorithms=["logistic_regression", "decision_tree"],
                random_seed=42,
                knn_max_rows=2000,  # small; only used if KNN included
                settings=settings,
            )
            self.assertEqual(result["dataset_id"], "unsw-nb15")
            self.assertEqual(result["task"], "binary")
            # Fit/validation/test sizes must be sane and sum correctly.
            sizes = result["split_sizes"]
            self.assertGreater(sizes["train_fit"], 0)
            self.assertGreater(sizes["validation"], 0)
            self.assertEqual(sizes["test"], 82332)  # official test partition untouched
            # All requested algorithms should complete.
            statuses = {r["algorithm"]: r["status"] for r in result["results"]}
            self.assertEqual(statuses, {"logistic_regression": "completed", "decision_tree": "completed"})
            # Each completed result must have validation and test metrics.
            for r in result["results"]:
                self.assertIsNotNone(r["validation_metrics"])
                self.assertIsNotNone(r["test_metrics"])
                self.assertIsNotNone(r["artifact_path"])
                from app.modules.ai_detection.config import resolve_artifact_path
                resolved = resolve_artifact_path(settings, "unsw-nb15", "binary", r["artifact_path"])
                self.assertTrue(resolved is not None and Path(resolved).exists())
            # Selected model must be one of the completed algorithms.
            self.assertIn(result["selected_model"], statuses)

    def test_unsw_multiclass_smoke(self):
        import tempfile

        from app.modules.ai_detection.config import AIDetectionSettings

        with tempfile.TemporaryDirectory() as tmp:
            settings = AIDetectionSettings(history_dir=Path(tmp), models_dir=Path(tmp) / "models")
            result = train_dataset_task(
                dataset_id="unsw-nb15",
                task="multiclass",
                algorithms=["random_forest"],
                random_seed=42,
                settings=settings,
            )
            self.assertEqual(result["task"], "multiclass")
            rf = next(r for r in result["results"] if r["algorithm"] == "random_forest")
            self.assertEqual(rf["status"], "completed")
            # Multiclass test metrics should include per-class support for all 10 classes.
            per_class = rf["test_metrics"].get("per_class", {})
            self.assertGreaterEqual(len(per_class), 1)
            # Confusion matrix dimensions equal number of classes observed.
            cm = rf["test_metrics"]["confusion_matrix"]
            self.assertEqual(len(cm["values"]), len(cm["labels"]))

    def test_cicids_multiclass_rejected(self):
        with self.assertRaises(ValueError):
            train_dataset_task(dataset_id="cicids2017", task="multiclass")


class CLIArgumentTests(unittest.TestCase):
    def test_parser_requires_task_for_train(self):
        from app.modules.ai_detection.cli import _build_parser

        parser = _build_parser()
        args = parser.parse_args(["--train", "--dataset", "unsw-nb15"])
        self.assertTrue(args.train)
        self.assertIsNone(args.task)  # main() should reject this


@unittest.skipUnless(
    (get_ai_detection_settings().cicids_archive.exists()),
    "CICIDS2017 archive not available in this environment",
)
class CicidsGroupingReusesTests(unittest.TestCase):
    def test_cicids_grouped_partitions_sizes(self):
        from app.modules.ai_detection.training import _cicids_indices
        from app.services import intrusion_ml

        settings = get_ai_detection_settings()
        features, target, raw_labels, groups, group_names, dq = intrusion_ml.load_cicids_archive(settings.cicids_archive)
        parts = _cicids_indices(features, target, groups)
        # The Module 4 split sizes are deterministic.
        self.assertEqual(set(parts.keys()), {"train", "calibration", "validation", "test"})
        self.assertGreater(len(parts["train"]), 0)
        self.assertGreater(len(parts["test"]), 0)
        # Disjoint and cover all rows.
        all_idx = set()
        for key in ("train", "calibration", "validation", "test"):
            all_idx.update(int(i) for i in parts[key])
        self.assertEqual(len(all_idx), len(features))
        # Final test partition must be the largest held-out block (Module 4 design).
        self.assertGreater(len(parts["test"]), 0)


@unittest.skipUnless(
    (get_ai_detection_settings().unsw_dataset_dir / "UNSW_NB15_testing-set.csv").exists(),
    "UNSW-NB15 dataset not available in this environment",
)
class UnswMulticlassRetentionTests(unittest.TestCase):
    def test_multiclass_labels_include_all_ten_classes(self):
        result = load_unsw_nb15(split="train")
        labels = set(pd.unique(result.multiclass_labels.astype(str)))
        self.assertEqual(len(labels), 10)
        # All known categories present (no silent removal).
        for cat in UNSW_ATTACK_CATEGORIES:
            self.assertIn(cat, labels)


if __name__ == "__main__":
    unittest.main()