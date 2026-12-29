"""Phase 3 tests: behavioral analysis using trained Phase 2 models.

Uses small synthetic fixtures for fast unit tests. Real-data tests are skipped
when datasets or trained models are unavailable. No metrics in tests are
presented as real dataset benchmark results. No database or live-detection
side effects are exercised.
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
    CICIDS_FEATURE_COLUMNS,
    UNSW_FEATURE_COLUMNS,
    UNSW_ATTACK_CATEGORIES,
    get_ai_detection_settings,
)
from app.modules.ai_detection.behavior import (
    BehaviorAnalysisResult,
    analyze_flow,
    analyze_flows,
    get_available_models,
    _detect_traffic_volume_anomaly,
    _detect_flow_rate_anomaly,
    _detect_protocol_port_anomaly,
    _detect_connection_pattern_anomaly,
    _compute_risk_level,
)
from app.modules.ai_detection.history import read_run_history


# ---------------------------------------------------------------------------
# Synthetic fixtures
# ---------------------------------------------------------------------------

def _make_cicids_features(overrides: dict | None = None) -> dict:
    """Normal CICIDS2017 flow: benign, low volume, normal rate."""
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
    """Normal UNSW-NB15 flow: benign, common protocol/port."""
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


def _make_high_volume_cicids() -> dict:
    return _make_cicids_features({
        "Total Fwd Packets": 2000,
        "Total Backward Packets": 1500,
    })


def _make_high_rate_cicids() -> dict:
    return _make_cicids_features({
        "Flow Packets/s": 5000.0,
        "Flow IAT Mean": 100.0,
    })


def _make_unusual_proto_cicids() -> dict:
    return _make_cicids_features({"Protocol": 99})


def _make_high_volume_unsw() -> dict:
    return _make_unsw_features({"spkts": 2000, "dpkts": 1500})


# ---------------------------------------------------------------------------
# Rule-based detector tests
# ---------------------------------------------------------------------------

class RuleBasedDetectorTests(unittest.TestCase):
    def test_traffic_volume_anomaly_detected(self):
        obs = _detect_traffic_volume_anomaly({
            "Total Fwd Packets": 2000,
            "Total Backward Packets": 1500,
        })
        self.assertIsNotNone(obs)
        self.assertEqual(obs["observation"], "unusual_traffic_volume")
        self.assertGreater(obs["total_packets"], 1000)

    def test_traffic_volume_normal(self):
        obs = _detect_traffic_volume_anomaly({
            "Total Fwd Packets": 10,
            "Total Backward Packets": 5,
        })
        self.assertIsNone(obs)

    def test_flow_rate_anomaly_detected(self):
        obs = _detect_flow_rate_anomaly({
            "Flow Packets/s": 5000.0,
            "Flow IAT Mean": 100.0,
        })
        self.assertIsNotNone(obs)
        self.assertEqual(obs["observation"], "abnormal_flow_rate")
        self.assertIn("high_packet_rate", obs.get("observations", []))
        self.assertIn("low_interarrival_time", obs.get("observations", []))

    def test_flow_rate_normal(self):
        obs = _detect_flow_rate_anomaly({
            "Flow Packets/s": 15.0,
            "Flow IAT Mean": 50_000.0,
        })
        self.assertIsNone(obs)

    def test_protocol_port_anomaly_detected(self):
        obs = _detect_protocol_port_anomaly({"Protocol": 99, "source_port": 60000})
        self.assertIsNotNone(obs)
        self.assertEqual(obs["observation"], "unusual_protocol_port")
        self.assertIn("unusual_protocol", obs.get("observations", []))

    def test_protocol_port_normal(self):
        obs = _detect_protocol_port_anomaly({"Protocol": 6, "source_port": 80})
        self.assertIsNone(obs)

    def test_connection_pattern_repeated(self):
        base = _make_cicids_features()
        flows = [dict(base) for _ in range(3)]
        obs = _detect_connection_pattern_anomaly(flows[0], flows)
        # Same endpoints repeated -> may or may not flag depending on IP fields
        # Since base has no source_ip/destination_ip, should return None
        self.assertIsNone(obs)

    def test_connection_pattern_with_ips(self):
        flows = []
        for i in range(3):
            flows.append({
                **_make_cicids_features(),
                "source_ip": "10.0.0.1",
                "destination_ip": "10.0.0.2",
                "source_port": 12345,
                "destination_port": 80,
            })
        obs = _detect_connection_pattern_anomaly(flows[0], flows)
        self.assertIsNotNone(obs)
        self.assertEqual(obs["observation"], "repeated_connection_pattern")
        self.assertEqual(obs["match_count"], 3)

    def test_connection_pattern_single(self):
        flows = [{
            **_make_cicids_features(),
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "source_port": 12345,
            "destination_port": 80,
        }]
        obs = _detect_connection_pattern_anomaly(flows[0], flows)
        self.assertIsNone(obs)


class RiskLevelTests(unittest.TestCase):
    def test_risk_benign_when_normal(self):
        level = _compute_risk_level(None, [], "unsw-nb15")
        self.assertEqual(level, "benign")

    def test_risk_low_with_rule_observation(self):
        level = _compute_risk_level(None, [{"observation": "unusual_traffic_volume"}], "unsw-nb15")
        self.assertEqual(level, "low")

    def test_risk_medium_with_ml_attack(self):
        ml = {"prediction_label": "ATTACK", "probability_attack": 0.9}
        level = _compute_risk_level(ml, [], "unsw-nb15")
        self.assertIn(level, ("medium", "high", "critical"))

    def test_risk_cicids_lightly_weighted(self):
        ml = {"prediction_label": "ATTACK", "probability_attack": 0.9}
        level_cicids = _compute_risk_level(ml, [], "cicids2017")
        level_unsw = _compute_risk_level(ml, [], "unsw-nb15")
        # CICIDS2017 is weighed lightly due to poor benchmark performance
        risk_order = {"benign": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        self.assertLessEqual(risk_order[level_cicids], risk_order[level_unsw])


# ---------------------------------------------------------------------------
# Schema and input validation tests
# ---------------------------------------------------------------------------

class SchemaValidationTests(unittest.TestCase):
    def test_unknown_dataset_raises(self):
        with self.assertRaises(ValueError):
            analyze_flow(_make_cicids_features(), dataset_id="unknown-dataset")

    def test_cicids_multiclass_rejected(self):
        with self.assertRaises(ValueError):
            analyze_flow(_make_cicids_features(), dataset_id="cicids2017", task="multiclass")

    def test_missing_columns_handled_gracefully(self):
        # Provide empty features - missing columns become NaN, should not crash
        result = analyze_flow({}, dataset_id="cicids2017", task="binary")
        self.assertIsInstance(result, BehaviorAnalysisResult)
        self.assertIn(result.behavior_category, ("normal", "anomalous", "suspicious"))

    def test_unsw_with_wrong_columns_uses_expected_schema(self):
        result = analyze_flow(
            {"dur": 1.0, "proto": "tcp"}, dataset_id="unsw-nb15", task="binary"
        )
        self.assertIsInstance(result, BehaviorAnalysisResult)
        # Evidence should show few features present
        self.assertLess(result.evidence["features_present"], 10)


# ---------------------------------------------------------------------------
# Behavior analysis tests (normal vs suspicious)
# ---------------------------------------------------------------------------

class BehaviorAnalysisTests(unittest.TestCase):
    def test_normal_cicids_flow(self):
        result = analyze_flow(_make_cicids_features(), dataset_id="cicids2017", task="binary")
        self.assertIsInstance(result, BehaviorAnalysisResult)
        self.assertEqual(result.dataset_used, "cicids2017")
        self.assertEqual(result.model_used, "cicids2017/binary/logistic_regression")
        self.assertIsNotNone(result.explanation)
        self.assertIsNotNone(result.limitations)
        self.assertTrue(any("experimental" in l.lower() for l in result.limitations))
        self.assertIsNotNone(result.analyzed_at)

    def test_high_volume_cicids_flow(self):
        result = analyze_flow(_make_high_volume_cicids(), dataset_id="cicids2017", task="binary")
        self.assertIsInstance(result, BehaviorAnalysisResult)
        # High volume should trigger rule-based observation
        self.assertGreaterEqual(len(result.rule_based_observations), 1)
        vol_obs = [o for o in result.rule_based_observations if o.get("observation") == "unusual_traffic_volume"]
        self.assertEqual(len(vol_obs), 1)
        self.assertIn(result.behavior_category, ("anomalous", "suspicious"))

    def test_high_rate_cicids_flow(self):
        result = analyze_flow(_make_high_rate_cicids(), dataset_id="cicids2017", task="binary")
        rate_obs = [o for o in result.rule_based_observations if o.get("observation") == "abnormal_flow_rate"]
        self.assertEqual(len(rate_obs), 1)

    def test_unusual_protocol_cicids_flow(self):
        result = analyze_flow(_make_unusual_proto_cicids(), dataset_id="cicids2017", task="binary")
        proto_obs = [o for o in result.rule_based_observations if o.get("observation") == "unusual_protocol_port"]
        self.assertEqual(len(proto_obs), 1)

    def test_normal_unsw_binary_flow(self):
        result = analyze_flow(_make_unsw_features(), dataset_id="unsw-nb15", task="binary")
        self.assertIsInstance(result, BehaviorAnalysisResult)
        self.assertEqual(result.dataset_used, "unsw-nb15")
        self.assertEqual(result.model_used, "unsw-nb15/binary/random_forest")

    def test_high_volume_unsw_binary_flow(self):
        result = analyze_flow(_make_high_volume_unsw(), dataset_id="unsw-nb15", task="binary")
        vol_obs = [o for o in result.rule_based_observations if o.get("observation") == "unusual_traffic_volume"]
        self.assertEqual(len(vol_obs), 1)

    def test_unsw_multiclass_flow(self):
        result = analyze_flow(_make_unsw_features(), dataset_id="unsw-nb15", task="multiclass")
        self.assertIsInstance(result, BehaviorAnalysisResult)
        self.assertEqual(result.dataset_used, "unsw-nb15")
        self.assertEqual(result.model_used, "unsw-nb15/multiclass/decision_tree")


# ---------------------------------------------------------------------------
# Evidence and explanation tests
# ---------------------------------------------------------------------------

class EvidenceExplanationTests(unittest.TestCase):
    def test_result_has_all_required_fields(self):
        result = analyze_flow(_make_cicids_features(), dataset_id="cicids2017", task="binary")
        self.assertIsInstance(result.behavior_category, str)
        self.assertIsInstance(result.risk_level, str)
        self.assertIsInstance(result.evidence, dict)
        self.assertIsInstance(result.explanation, str)
        self.assertIsInstance(result.limitations, list)
        self.assertIsInstance(result.analyzed_at, str)
        self.assertIn(result.risk_level, ("benign", "low", "medium", "high", "critical"))
        self.assertIn(result.behavior_category, ("normal", "anomalous", "suspicious"))

    def test_explanation_mentions_cicids_limitations(self):
        result = analyze_flow(_make_cicids_features(), dataset_id="cicids2017", task="binary")
        self.assertTrue(any("experimental" in l.lower() for l in result.limitations))
        self.assertTrue(any("recall" in l.lower() for l in result.limitations))

    def test_evidence_includes_feature_counts(self):
        result = analyze_flow(_make_cicids_features(), dataset_id="cicids2017", task="binary")
        self.assertEqual(result.evidence["feature_count"], len(CICIDS_FEATURE_COLUMNS))
        self.assertEqual(result.evidence["features_present"], len(CICIDS_FEATURE_COLUMNS))

    def test_no_side_effects_on_input(self):
        original = _make_cicids_features()
        import copy
        snapshot = copy.deepcopy(original)
        analyze_flow(original, dataset_id="cicids2017", task="binary")
        self.assertEqual(original, snapshot)


# ---------------------------------------------------------------------------
# Batch analysis tests
# ---------------------------------------------------------------------------

class BatchAnalysisTests(unittest.TestCase):
    def test_analyze_flows_batch(self):
        flows = [_make_cicids_features() for _ in range(3)]
        results = analyze_flows(flows, dataset_id="cicids2017", task="binary")
        self.assertEqual(len(results), 3)
        for r in results:
            self.assertIsInstance(r, BehaviorAnalysisResult)

    def test_batch_connection_pattern_detection(self):
        flows = []
        for i in range(3):
            flows.append({
                **_make_cicids_features(),
                "source_ip": "10.0.0.1",
                "destination_ip": "10.0.0.2",
                "source_port": 12345,
                "destination_port": 80,
            })
        results = analyze_flows(flows, dataset_id="cicids2017", task="binary")
        pattern_obs = [
            o for r in results
            for o in r.rule_based_observations
            if o.get("observation") == "repeated_connection_pattern"
        ]
        self.assertGreaterEqual(len(pattern_obs), 1)


# ---------------------------------------------------------------------------
# Model availability tests (skip when models unavailable)
# ---------------------------------------------------------------------------

class ModelAvailabilityTests(unittest.TestCase):
    def test_get_available_models_returns_dict(self):
        models = get_available_models()
        self.assertIsInstance(models, dict)

    @unittest.skipUnless(
        (get_ai_detection_settings().unsw_dataset_dir / "UNSW_NB15_testing-set.csv").exists(),
        "UNSW-NB15 dataset not available",
    )
    def test_unsw_binary_model_selected(self):
        models = get_available_models()
        self.assertIn("unsw-nb15/binary", models)
        entry = models["unsw-nb15/binary"]
        self.assertEqual(entry["selected_algorithm"], "random_forest")

    @unittest.skipUnless(
        (get_ai_detection_settings().cicids_archive.exists()),
        "CICIDS2017 archive not available",
    )
    def test_cicids_binary_model_selected(self):
        models = get_available_models()
        self.assertIn("cicids2017/binary", models)
        entry = models["cicids2017/binary"]
        self.assertEqual(entry["selected_algorithm"], "logistic_regression")


if __name__ == "__main__":
    unittest.main()
