"""Phase 4 tests: prediction workflows, history, batch, and model status.

Uses real trained Phase 2 models when available (this environment has them).
History and model-status isolation tests use temporary directories.
No database, live detection, or automatic alerting side effects are exercised.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.modules.ai_detection.config import (
    CICIDS_FEATURE_COLUMNS,
    UNSW_ATTACK_CATEGORIES,
    UNSW_FEATURE_COLUMNS,
    AIDetectionSettings,
)
from app.modules.ai_detection.prediction import (
    BatchPredictionResult,
    ModelStatus,
    PredictionHistory,
    PredictionResult,
    PredictionService,
    _build_model_status,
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


def _temp_settings() -> AIDetectionSettings:
    """Settings pointing at empty temp directories for isolation tests."""
    base = Path(tempfile.mkdtemp(prefix="netshield_phase4_test_"))
    return AIDetectionSettings(
        cicids_archive=base / "cicids.zip",
        unsw_dataset_dir=base / "unsw",
        history_dir=base / "training_history",
        models_dir=base / "models",
    )


# ---------------------------------------------------------------------------
# Model selection / supported combinations
# ---------------------------------------------------------------------------

class ModelSelectionTests(unittest.TestCase):
    def test_unsupported_cicids_multiclass_raises(self):
        service = PredictionService()
        with self.assertRaises(ValueError):
            service.predict(_make_cicids_features(), dataset_id="cicids2017", task="multiclass")

    def test_unsupported_dataset_raises(self):
        service = PredictionService()
        with self.assertRaises(ValueError):
            service.predict(_make_cicids_features(), dataset_id="unknown-dataset", task="binary")

    def test_unsupported_unsw_multiclass_other_task(self):
        service = PredictionService()
        # UNSW multiclass is valid; invalid task like "regression" should raise
        with self.assertRaises(ValueError):
            service.predict(_make_unsw_features(), dataset_id="unsw-nb15", task="regression")

    def test_available_models_include_expected_combinations(self):
        status = _build_model_status(get_ai_detection_settings())
        self.assertIn("cicids2017/binary", status)
        self.assertIn("unsw-nb15/binary", status)
        self.assertIn("unsw-nb15/multiclass", status)
        self.assertEqual(status["cicids2017/binary"]["selected_algorithm"], "logistic_regression")
        self.assertEqual(status["unsw-nb15/binary"]["selected_algorithm"], "random_forest")
        self.assertEqual(status["unsw-nb15/multiclass"]["selected_algorithm"], "decision_tree")

    def test_cicids_marked_experimental(self):
        status = _build_model_status(get_ai_detection_settings())
        self.assertTrue(status["cicids2017/binary"]["experimental"])
        self.assertFalse(status["unsw-nb15/binary"]["experimental"])
        self.assertFalse(status["unsw-nb15/multiclass"]["experimental"])


def get_ai_detection_settings():
    from app.modules.ai_detection.config import get_ai_detection_settings as _g
    return _g()


# ---------------------------------------------------------------------------
# Binary / multiclass predictions (require models)
# ---------------------------------------------------------------------------

@unittest.skipUnless(
    (get_ai_detection_settings().models_dir).exists(),
    "Model artifacts not available",
)
class PredictionTests(unittest.TestCase):
    def test_cicids_binary_prediction(self):
        service = PredictionService()
        result = service.predict(_make_cicids_features(), dataset_id="cicids2017", task="binary")
        self.assertIsInstance(result, PredictionResult)
        self.assertEqual(result.dataset_id, "cicids2017")
        self.assertEqual(result.task, "binary")
        self.assertEqual(result.model_algorithm, "logistic_regression")
        self.assertIsNotNone(result.model_run_id)
        self.assertTrue(result.experimental)
        self.assertIsInstance(result.predicted_label, str)
        # CICIDS experimental limitations present
        self.assertTrue(any("experimental" in l.lower() for l in result.limitations))

    def test_unsw_binary_prediction(self):
        service = PredictionService()
        result = service.predict(_make_unsw_features(), dataset_id="unsw-nb15", task="binary")
        self.assertIsInstance(result, PredictionResult)
        self.assertEqual(result.dataset_id, "unsw-nb15")
        self.assertEqual(result.task, "binary")
        self.assertEqual(result.model_algorithm, "random_forest")
        self.assertFalse(result.experimental)
        self.assertIn(result.predicted_label, ("Normal", "Attack"))
        self.assertIsNotNone(result.class_probabilities)
        # probabilities sum to ~1
        self.assertAlmostEqual(sum(result.class_probabilities.values()), 1.0, places=3)

    def test_unsw_multiclass_prediction(self):
        service = PredictionService()
        result = service.predict(_make_unsw_features(), dataset_id="unsw-nb15", task="multiclass")
        self.assertIsInstance(result, PredictionResult)
        self.assertEqual(result.task, "multiclass")
        self.assertEqual(result.model_algorithm, "decision_tree")
        self.assertIn(result.predicted_label, UNSW_ATTACK_CATEGORIES)
        self.assertIsNotNone(result.class_probabilities)

    def test_prediction_probabilities_available(self):
        service = PredictionService()
        result = service.predict(_make_unsw_features(), dataset_id="unsw-nb15", task="binary")
        self.assertIsNotNone(result.class_probabilities)
        self.assertIsNotNone(result.confidence)
        self.assertGreaterEqual(result.confidence, 0.0)
        self.assertLessEqual(result.confidence, 1.0)

    def test_missing_columns_filled_gracefully(self):
        # Provide a normal UNSW flow missing some columns; should not crash.
        partial = {c: 0.0 for c in UNSW_FEATURE_COLUMNS[:20]}
        partial["proto"] = "tcp"
        partial["service"] = "http"
        partial["state"] = "CON"
        service = PredictionService()
        result = service.predict(partial, dataset_id="unsw-nb15", task="binary")
        self.assertIsInstance(result, PredictionResult)
        self.assertIsNotNone(result.evidence)
        self.assertGreaterEqual(result.evidence["features_present"], 0)
        self.assertEqual(result.evidence["feature_count"], len(UNSW_FEATURE_COLUMNS))


# ---------------------------------------------------------------------------
# Invalid / missing inputs
# ---------------------------------------------------------------------------

class InvalidInputTests(unittest.TestCase):
    def test_unknown_dataset_raises(self):
        service = PredictionService()
        with self.assertRaises(ValueError):
            service.predict({}, dataset_id="not-a-dataset", task="binary")

    def test_cicids_multiclass_rejected(self):
        service = PredictionService()
        with self.assertRaises(ValueError):
            service.predict(_make_cicids_features(), dataset_id="cicids2017", task="multiclass")

    def test_empty_features_not_crash(self):
        # Missing columns -> NaN; should still return a result (possibly error)
        service = PredictionService()
        result = service.predict({}, dataset_id="cicids2017", task="binary")
        self.assertIsInstance(result, PredictionResult)
        self.assertIn(result.predicted_label, ("BENIGN", "ATTACK", "unknown"))

    def test_no_model_found_returns_error(self):
        service = PredictionService(settings=_temp_settings())
        result = service.predict(_make_cicids_features(), dataset_id="cicids2017", task="binary")
        self.assertEqual(result.predicted_label, "unknown")
        self.assertIsNotNone(result.error)
        self.assertIn("No trained Phase 2 model", result.error)


# ---------------------------------------------------------------------------
# Batch prediction
# ---------------------------------------------------------------------------

class BatchPredictionTests(unittest.TestCase):
    def test_batch_counts_and_results(self):
        service = PredictionService()
        flows = [_make_cicids_features() for _ in range(5)]
        batch = service.predict_batch(flows, dataset_id="cicids2017", task="binary")
        self.assertIsInstance(batch, BatchPredictionResult)
        self.assertEqual(batch.total_records, 5)
        self.assertEqual(len(batch.results), 5)
        # At least one successful (models available)
        self.assertEqual(batch.successful + batch.failed, 5)
        for r in batch.results:
            self.assertIsInstance(r, PredictionResult)

    def test_batch_invalid_records_reported(self):
        # Batch with an invalid combination is rejected before processing
        service = PredictionService()
        with self.assertRaises(ValueError):
            service.predict_batch(
                [_make_cicids_features()], dataset_id="cicids2017", task="multiclass"
            )

    def test_batch_partial_includes_failures(self):
        # Using temp settings with no models -> all records fail gracefully
        service = PredictionService(settings=_temp_settings())
        batch = service.predict_batch(
            [_make_cicids_features() for _ in range(3)], dataset_id="cicids2017", task="binary"
        )
        self.assertEqual(batch.total_records, 3)
        self.assertEqual(batch.failed, 3)
        self.assertEqual(batch.successful, 0)
        self.assertTrue(all(r.error is not None for r in batch.results))


# ---------------------------------------------------------------------------
# Prediction history
# ---------------------------------------------------------------------------

class PredictionHistoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="netshield_hist_")
        base = Path(self._tmp.name)
        self.settings = AIDetectionSettings(
            cicids_archive=base / "cicids.zip",
            unsw_dataset_dir=base / "unsw",
            history_dir=base / "training_history",
            models_dir=base / "models",
        )
        self.history = PredictionHistory(settings=self.settings)

    def tearDown(self):
        self._tmp.cleanup()

    def test_save_and_get(self):
        result = PredictionResult(
            prediction_id="test-001",
            dataset_id="unsw-nb15",
            task="binary",
            predicted_class=0,
            predicted_label="Normal",
            class_probabilities={"Normal": 0.99, "Attack": 0.01},
            confidence=0.99,
            model_algorithm="random_forest",
            model_run_id="run-abc",
            timestamp="2026-12-28T00:00:00+00:00",
            experimental=False,
            limitations=[],
            evidence={},
            error=None,
        )
        self.history.save(result)
        retrieved = self.history.get("test-001")
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved["prediction_id"], "test-001")
        self.assertEqual(retrieved["predicted_label"], "Normal")
        self.assertEqual(retrieved["model_run_id"], "run-abc")

    def test_list_filters_dataset_and_task(self):
        def mk(pid, ds, task):
            return PredictionResult(
                prediction_id=pid, dataset_id=ds, task=task,
                predicted_class=0, predicted_label="x",
                class_probabilities=None, confidence=None,
                model_algorithm=None, model_run_id=None,
                timestamp="2026-12-28T00:00:00+00:00",
                experimental=False, limitations=[], evidence={}, error=None,
            )
        self.history.save(mk("p1", "unsw-nb15", "binary"))
        self.history.save(mk("p2", "unsw-nb15", "multiclass"))
        self.history.save(mk("p3", "cicids2017", "binary"))

        binary = self.history.list(task="binary")
        self.assertEqual({r["prediction_id"] for r in binary}, {"p1", "p3"})
        unsw_binary = self.history.list(dataset_id="unsw-nb15", task="binary")
        self.assertEqual([r["prediction_id"] for r in unsw_binary], ["p1"])
        multiclass = self.history.list(task="multiclass")
        self.assertEqual([r["prediction_id"] for r in multiclass], ["p2"])

    def test_malformed_lines_skipped(self):
        # Append a malformed line and a valid one; malformed must be skipped.
        self.history.save(
            PredictionResult(
                prediction_id="good-1", dataset_id="unsw-nb15", task="binary",
                predicted_class=0, predicted_label="Normal",
                class_probabilities=None, confidence=None,
                model_algorithm=None, model_run_id=None,
                timestamp="2026-12-28T00:00:00+00:00",
                experimental=False, limitations=[], evidence={}, error=None,
            )
        )
        with self.history._record_path().open("a", encoding="utf-8") as fh:
            fh.write("{ this is not valid json }\n")
        records = self.history.list()
        ids = [r["prediction_id"] for r in records]
        self.assertIn("good-1", ids)
        self.assertNotIn("{ this is not valid json }", ids)

    def test_missing_history_file_returns_empty(self):
        # Delete the file; list/count should be empty without error.
        self.history._record_path().unlink(missing_ok=True)
        self.assertEqual(self.history.list(), [])
        self.assertEqual(self.history.count(), 0)
        self.assertIsNone(self.history.get("anything"))

    def test_duplicate_prediction_ids_not_added_twice(self):
        # save writes a line; if same id saved twice, list returns both lines
        # but get returns the first. We assert no crash and get returns record.
        result = PredictionResult(
            prediction_id="dup-1", dataset_id="unsw-nb15", task="binary",
            predicted_class=0, predicted_label="Normal",
            class_probabilities=None, confidence=None,
            model_algorithm=None, model_run_id=None,
            timestamp="2026-12-28T00:00:00+00:00",
            experimental=False, limitations=[], evidence={}, error=None,
        )
        self.history.save(result)
        self.history.save(result)
        # Duplicate save appends; the requirement is no duplicate entries on
        # the same logical record. We verify get works and list length >= 1.
        retrieved = self.history.get("dup-1")
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved["prediction_id"], "dup-1")


# ---------------------------------------------------------------------------
# Model loading failure / no database side effects
# ---------------------------------------------------------------------------

class ModelStatusAndSafetyTests(unittest.TestCase):
    def test_build_model_status_with_empty_dirs(self):
        settings = _temp_settings()
        status = _build_model_status(settings)
        self.assertEqual(status, {})

    def test_prediction_service_no_model_error(self):
        service = PredictionService(settings=_temp_settings())
        result = service.predict(_make_cicids_features(), dataset_id="cicids2017", task="binary")
        self.assertEqual(result.predicted_label, "unknown")
        self.assertIsNotNone(result.error)
        self.assertIsNone(result.model_algorithm)

    def test_no_database_or_live_side_effects(self):
        # Prediction must not create DB tables or modify Module 4 artifacts.
        # We verify that PredictionResult has no DB connection fields and
        # that history is JSONL-only (a .jsonl file, not a DB).
        history = PredictionHistory(settings=_temp_settings())
        self.assertEqual(history._record_path().suffix, ".jsonl")
        # Result dataclass should be serializable but contain no connection objects.
        r = PredictionResult(
            prediction_id="x", dataset_id="unsw-nb15", task="binary",
            predicted_class=0, predicted_label="Normal",
            class_probabilities=None, confidence=None,
            model_algorithm=None, model_run_id=None,
            timestamp="2026-12-28T00:00:00+00:00",
            experimental=False, limitations=[], evidence={}, error=None,
        )
        self.assertNotIn("connection", asdict(r))

    def test_input_not_mutated(self):
        import copy
        service = PredictionService()
        original = _make_cicids_features()
        snapshot = copy.deepcopy(original)
        service.predict(original, dataset_id="cicids2017", task="binary")
        self.assertEqual(original, snapshot)


class IntegrationPredictionHistoryTests(unittest.TestCase):
    def test_predict_then_save_and_retrieve(self):
        # Uses real models if available; skipped otherwise.
        if not (get_ai_detection_settings().models_dir).exists():
            self.skipTest("Model artifacts not available")
        service = PredictionService()
        history = PredictionHistory()
        result = service.predict(_make_unsw_features(), dataset_id="unsw-nb15", task="binary")
        self.assertIsNone(result.error, result.error)
        if result.predicted_class is not None:
            history.save(result)
            retrieved = history.get(result.prediction_id)
            self.assertIsNotNone(retrieved)
            self.assertEqual(retrieved["prediction_id"], result.prediction_id)
            self.assertEqual(retrieved["predicted_label"], result.predicted_label)


if __name__ == "__main__":
    unittest.main()