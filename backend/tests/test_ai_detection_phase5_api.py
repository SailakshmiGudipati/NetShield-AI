"""Phase 5 API tests: AI Detection dashboard data endpoints.

Tests the router helper functions and the underlying Phase 1-4 services that
power the dashboard (performance comparison, schema, prediction, history,
behavioral analysis). No HTTP auth required; no database tables or migrations.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.modules.ai_detection.config import (
    CICIDS_FEATURE_COLUMNS,
    UNSW_ATTACK_CATEGORIES,
    UNSW_FEATURE_COLUMNS,
    get_ai_detection_settings,
)
from app.modules.ai_detection.prediction import PredictionHistory, PredictionService
from app.modules.ai_detection.behavior import analyze_flow
from app.routers.ai_detection import (
    _build_model_status,
    _performance_comparison,
    _validate_combination,
    _expected_columns,
)


def _make_cicids_features(overrides: dict | None = None) -> dict:
    base = {
        "Protocol": 6,
        "Flow Duration": 1_000_000,
        "Total Fwd Packets": 10,
        "Total Backward Packets": 5,
        "Flow Packets/s": 15.0,
        "Flow IAT Mean": 50_000.0,
    }
    if overrides:
        base.update(overrides)
    return base


def _make_unsw_features(overrides: dict | None = None) -> dict:
    base = {col: 0.0 for col in UNSW_FEATURE_COLUMNS}
    base.update({
        "proto": "tcp",
        "service": "http",
        "state": "CON",
        "dur": 1.0,
        "spkts": 10,
        "dpkts": 5,
        "sbytes": 1000,
        "dbytes": 500,
        "rate": 15.0,
        "sttl": 255,
        "dttl": 255,
        "sload": 100.0,
        "dload": 50.0,
    })
    if overrides:
        base.update(overrides)
    return base


class PerformanceComparisonTests(unittest.TestCase):
    def setUp(self):
        self.comp = _performance_comparison()

    def _combo(self, dataset_id, task):
        for c in self.comp["combinations"]:
            if c["dataset_id"] == dataset_id and c["task"] == task:
                return c
        self.fail(f"Missing combination {dataset_id}/{task}")

    def test_three_combinations_present(self):
        combos = {(c["dataset_id"], c["task"]) for c in self.comp["combinations"]}
        self.assertEqual(
            combos,
            {
                ("cicids2017", "binary"),
                ("unsw-nb15", "binary"),
                ("unsw-nb15", "multiclass"),
            },
        )

    def test_selected_algorithms_match_phase2(self):
        self.assertEqual(self._combo("cicids2017", "binary")["selected_algorithm"], "logistic_regression")
        self.assertEqual(self._combo("unsw-nb15", "binary")["selected_algorithm"], "random_forest")
        self.assertEqual(self._combo("unsw-nb15", "multiclass")["selected_algorithm"], "decision_tree")

    def test_all_five_algorithms_listed(self):
        for c in self.comp["combinations"]:
            algs = {a["algorithm"] for a in c["algorithms"]}
            self.assertEqual(
                algs,
                {"logistic_regression", "decision_tree", "random_forest", "knn", "gradient_boosting"},
                msg=f"{c['dataset_id']}/{c['task']} missing algorithms",
            )

    def test_validation_and_test_metrics_present(self):
        for c in self.comp["combinations"]:
            if not c["available"]:
                continue
            for a in c["algorithms"]:
                # Metrics may be absent for some algorithms but the run should
                # carry at least one metric block for the selected model.
                if a["selected"]:
                    self.assertIsNotNone(a["validation_metrics"], msg="selected model missing validation metrics")
                    self.assertIsNotNone(a["test_metrics"], msg="selected model missing test metrics")

    def test_cicids_reference_values(self):
        combo = self._combo("cicids2017", "binary")
        lr = next(a for a in combo["algorithms"] if a["algorithm"] == "logistic_regression")
        val = lr["validation_metrics"] or {}
        test = lr["test_metrics"] or {}
        self.assertAlmostEqual(val.get("macro_f1"), 0.5819, places=3)
        # Held-out test attack recall ~0.1322 lives in test_metrics recall/attack recall.
        recall = test.get("recall")
        self.assertIsNotNone(recall)
        self.assertLess(recall, 0.2, msg="CICIDS test recall should reflect poor performance")

    def test_unsw_binary_reference_value(self):
        combo = self._combo("unsw-nb15", "binary")
        rf = next(a for a in combo["algorithms"] if a["algorithm"] == "random_forest")
        val = rf["validation_metrics"] or {}
        self.assertAlmostEqual(val.get("macro_f1"), 0.9400, places=3)

    def test_unsw_multiclass_reference_value(self):
        combo = self._combo("unsw-nb15", "multiclass")
        dt = next(a for a in combo["algorithms"] if a["algorithm"] == "decision_tree")
        val = dt["validation_metrics"] or {}
        self.assertAlmostEqual(val.get("macro_f1"), 0.5252, places=3)

    def test_statuses_mark_cicids_experimental(self):
        statuses = _build_model_status(get_ai_detection_settings())
        self.assertTrue(statuses["cicids2017/binary"]["experimental"])
        self.assertFalse(statuses["unsw-nb15/binary"]["experimental"])
        self.assertFalse(statuses["unsw-nb15/multiclass"]["experimental"])


class SchemaTests(unittest.TestCase):
    def test_expected_columns(self):
        self.assertEqual(_expected_columns("cicids2017", "binary"), list(CICIDS_FEATURE_COLUMNS))
        self.assertEqual(_expected_columns("unsw-nb15", "binary"), list(UNSW_FEATURE_COLUMNS))
        self.assertEqual(_expected_columns("unsw-nb15", "multiclass"), list(UNSW_FEATURE_COLUMNS))

    def test_cicids_multiclass_rejected(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as ctx:
            _expected_columns("cicids2017", "multiclass")
        self.assertEqual(ctx.exception.status_code, 400)

    def test_unsupported_combo_rejected(self):
        with self.assertRaises(Exception):
            _validate_combination("cicids2017", "multiclass")
        with self.assertRaises(Exception):
            _validate_combination("unknown-dataset", "binary")


class PredictionEndpointLogicTests(unittest.TestCase):
    def setUp(self):
        self.service = PredictionService()

    def test_unsw_binary_prediction(self):
        if not (get_ai_detection_settings().models_dir).exists():
            self.skipTest("Model artifacts not available")
        res = self.service.predict(_make_unsw_features(), "unsw-nb15", task="binary")
        self.assertIsNone(res.error, res.error)
        self.assertIn(res.predicted_label, ("Normal", "Attack"))
        self.assertEqual(res.model_algorithm, "random_forest")
        self.assertIsNotNone(res.class_probabilities)

    def test_unsw_multiclass_prediction(self):
        if not (get_ai_detection_settings().models_dir).exists():
            self.skipTest("Model artifacts not available")
        res = self.service.predict(_make_unsw_features(), "unsw-nb15", task="multiclass")
        self.assertIsNone(res.error, res.error)
        self.assertIn(res.predicted_label, UNSW_ATTACK_CATEGORIES)
        self.assertEqual(res.model_algorithm, "decision_tree")

    def test_cicids_binary_prediction_experimental(self):
        if not (get_ai_detection_settings().models_dir).exists():
            self.skipTest("Model artifacts not available")
        res = self.service.predict(_make_cicids_features(), "cicids2017", task="binary")
        self.assertIsNone(res.error, res.error)
        self.assertTrue(res.experimental)
        self.assertTrue(any("experimental" in l.lower() for l in res.limitations))

    def test_batch_prediction_counts(self):
        if not (get_ai_detection_settings().models_dir).exists():
            self.skipTest("Model artifacts not available")
        from app.modules.ai_detection.prediction import BatchPredictionResult
        # exercise predict_batch via service
        batch = self.service.predict_batch([_make_unsw_features() for _ in range(4)], "unsw-nb15", task="binary")
        self.assertIsInstance(batch, BatchPredictionResult)
        self.assertEqual(batch.total_records, 4)
        self.assertEqual(batch.successful + batch.failed, 4)


class BehavioralEndpointLogicTests(unittest.TestCase):
    def test_behavior_analysis_returns_fields(self):
        if not (get_ai_detection_settings().models_dir).exists():
            self.skipTest("Model artifacts not available")
        result = analyze_flow(_make_unsw_features(), "unsw-nb15", task="binary")
        for field in ("behavior_category", "risk_level", "evidence", "explanation", "limitations",
                      "rule_based_observations", "ml_prediction"):
            self.assertTrue(hasattr(result, field), msg=f"missing {field}")
        # Rule observations separate from ML prediction
        self.assertIsInstance(result.rule_based_observations, list)
        self.assertIn("ml_prediction", result.__dict__)

    def test_high_volume_triggers_volume_observation(self):
        feats = _make_unsw_features({"spkts": 2000, "dpkts": 1500})
        result = analyze_flow(feats, "unsw-nb15", task="binary")
        vol = [o for o in result.rule_based_observations if o.get("observation") == "unusual_traffic_volume"]
        self.assertEqual(len(vol), 1)


class PredictionHistoryEndpointTests(unittest.TestCase):
    def test_history_filters(self):
        history = PredictionHistory()
        # Use the real history read; just verify list returns a list and filters work.
        all_records = history.list()
        self.assertIsInstance(all_records, list)
        binary = history.list(task="binary")
        for r in binary:
            self.assertEqual(r["task"], "binary")
        unsw = history.list(dataset_id="unsw-nb15")
        for r in unsw:
            self.assertEqual(r["dataset_id"], "unsw-nb15")

    def test_get_by_id_roundtrip(self):
        # Save a synthetic record and retrieve it (uses temp history via direct file).
        import tempfile, json
        from pathlib import Path
        from app.modules.ai_detection.config import AIDetectionSettings
        with tempfile.TemporaryDirectory() as tmp:
            settings = AIDetectionSettings(
                cicids_archive=Path(tmp) / "c.zip",
                unsw_dataset_dir=Path(tmp) / "u",
                history_dir=Path(tmp) / "th",
                models_dir=Path(tmp) / "m",
            )
            h = PredictionHistory(settings=settings)
            # Save via PredictionResult
            from app.modules.ai_detection.prediction import PredictionResult
            res = PredictionResult(
                prediction_id="roundtrip-1", dataset_id="unsw-nb15", task="binary",
                predicted_class=0, predicted_label="Normal",
                class_probabilities={"Normal": 0.9, "Attack": 0.1},
                confidence=0.9, model_algorithm="random_forest", model_run_id="run-x",
                timestamp="2026-12-28T00:00:00+00:00",
                experimental=False, limitations=[], evidence={}, error=None,
            )
            h.save(res)
            self.assertIsNotNone(h.get("roundtrip-1"))
            self.assertEqual(len(h.list(dataset_id="unsw-nb15", task="binary")), 1)


if __name__ == "__main__":
    unittest.main()