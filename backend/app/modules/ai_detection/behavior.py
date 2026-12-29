"""Module 7 Phase 3: Behavioral Analysis.

Provides behavioral analysis capabilities using trained Phase 2 models
and rule-based anomaly detection.

Capabilities:
- Normal vs suspicious behavior analysis using trained ML models.
- Unusual traffic volume detection (rule-based).
- Abnormal packet and flow-rate detection (rule-based).
- Repeated connection and communication pattern detection (rule-based).
- Unusual protocol and port activity detection (rule-based).
- Attack-type identification using compatible trained models.
- Explainable results with behavior category, risk level, evidence,
  explanation, dataset/model used, confidence/probability, and limitations.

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

import math
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from .config import (
    CICIDS_FEATURE_COLUMNS,
    UNSW_FEATURE_COLUMNS,
    UNSW_ATTACK_CATEGORIES,
    AIDetectionSettings,
    get_ai_detection_settings,
    resolve_artifact_path,
)
from .history import read_run_history

# ---------------------------------------------------------------------------
# Rule-based detection thresholds (heuristics, not ML-derived).
# These are documented conservative defaults for flagging unusual flow
# characteristics. They are intentionally separate from ML predictions.
# ---------------------------------------------------------------------------

TRAFFIC_VOLUME_HIGH_PACKETS = 1_000
FLOW_RATE_HIGH_PACKETS_PER_SEC = 1_000.0
FLOW_IAT_LOW_MICROSECONDS = 1_000.0  # 1 ms inter-arrival mean is unusually low
VALID_PROTOCOLS = {1, 6, 17, 58}  # ICMP, TCP, UDP, ICMPv6
PRIVILEGED_PORT_MAX = 1024
EPHEMERAL_PORT_MIN = 49152
# Common well-known ports that are not flagged as anomalies even though <= 1024.
COMMON_PORTS = {22, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 8443}

RISK_ACTIONS = {
    "Critical": "Escalate for immediate human review; preserve evidence. Do not automatically block.",
    "High": "Prioritize analyst review and correlate related logs before any containment action.",
    "Medium": "Investigate context and compare with known activity; do not treat as a confirmed attack.",
    "Low": "Monitor and verify whether the activity is expected; do not automatically block it.",
    "Benign": "No immediate action; document as expected or low-risk and reassess if new evidence appears.",
}


@dataclass
class BehaviorAnalysisResult:
    """Result of behavioral analysis on a flow record."""

    behavior_category: str
    risk_level: str
    evidence: dict[str, Any]
    explanation: str
    dataset_used: str | None
    model_used: str | None
    confidence: float | None
    probability: float | None
    ml_prediction: dict[str, Any] | None
    rule_based_observations: list[dict[str, Any]]
    limitations: list[str]
    analyzed_at: str


@dataclass
class _ModelRef:
    dataset_id: str
    task: str
    algorithm: str
    artifact_path: str
    run_id: str | None = None
    result_count: int = 0
    pipeline: Any = None
    feature_columns: list[str] | None = None
    numeric_columns: list[str] | None = None
    categorical_columns: list[str] | None = None
    classes: Any = None
    loaded: bool = False
    load_error: str | None = None


class _ModelRegistry:
    """Lazy-loading registry for Phase 2 trained models.

    Discovers selected models from training history and loads artifacts
    on demand. When multiple runs exist for the same dataset/task, the
    most recent run is tried first; corrupt (unloadable) artifacts are
    skipped in favor of the next candidate. Models are cached after first
    successful load.
    """

    def __init__(self, settings: AIDetectionSettings | None = None):
        self._settings = settings or get_ai_detection_settings()
        self._cache: dict[tuple[str, str], _ModelRef | None] = {}

    def _discover(self) -> dict[tuple[str, str], list[_ModelRef]]:
        discovered: dict[tuple[str, str], list[_ModelRef]] = {}
        runs = read_run_history(settings=self._settings)
        for run in runs:
            if run.get("status") != "completed":
                continue
            dataset_id = run.get("dataset_id")
            task = run.get("target_type")
            selected = run.get("selected_model")
            run_id = run.get("run_id")
            results = run.get("results") or []
            if not dataset_id or not task or not selected:
                continue
            artifact_path = None
            for r in results:
                if r.get("algorithm") == selected and r.get("artifact_path"):
                    artifact_path = resolve_artifact_path(self._settings, dataset_id, task, r.get("artifact_path"))
                    if artifact_path:
                        break
            # Fallback: construct artifact path from run_id and selected model
            # for runs that don't record results (e.g., older Phase 2 runs).
            if not artifact_path and run_id:
                artifact_path = resolve_artifact_path(
                    self._settings, dataset_id, task, None, fallback_name=f"{run_id}_{selected}.joblib"
                )
            if not artifact_path:
                continue
            key = (dataset_id, task)
            discovered.setdefault(key, []).append(_ModelRef(
                dataset_id=dataset_id,
                task=task,
                algorithm=selected,
                artifact_path=artifact_path,
                run_id=run_id,
                result_count=len(results),
            ))
        # Try most recent runs first (run_id contains a timestamp).
        for key in discovered:
            discovered[key].sort(key=lambda ref: (ref.result_count, ref.run_id or ""), reverse=True)
        return discovered

    def _try_load(self, ref: _ModelRef) -> bool:
        """Attempt to load ref.artifact_path into ref. Returns True on success."""
        try:
            bundle = joblib.load(ref.artifact_path)
            ref.pipeline = bundle.get("pipeline")
            ref.feature_columns = bundle.get("feature_columns", [])
            ref.numeric_columns = bundle.get("numeric_columns", [])
            ref.categorical_columns = bundle.get("categorical_columns", [])
            ref.classes = bundle.get("classes", None)
            ref.loaded = True
            ref.load_error = None
            return True
        except Exception as exc:  # noqa: BLE001 - surface load failure gracefully
            ref.loaded = False
            ref.load_error = f"{type(exc).__name__}: {exc}"
            return False

    def get_model(self, dataset_id: str, task: str) -> _ModelRef | None:
        key = (dataset_id, task)
        if key in self._cache:
            return self._cache[key]

        discovered = self._discover()
        refs = discovered.get(key, [])

        for ref in refs:
            if self._try_load(ref):
                self._cache[key] = ref
                return ref

        # None loaded successfully; cache the last ref with error info.
        if refs:
            self._cache[key] = refs[-1]
            return refs[-1]

        self._cache[key] = None
        return None


_REGISTRY = _ModelRegistry()


def _as_dataframe(features: dict[str, Any], expected_columns: list[str]) -> pd.DataFrame:
    """Build a single-row DataFrame with exactly the expected columns.

    Missing columns are filled with NaN. Extra columns are dropped.
    """
    row = {col: features.get(col) for col in expected_columns}
    return pd.DataFrame([row], columns=expected_columns)


def _predict_binary(
    ref: _ModelRef, features_df: pd.DataFrame
) -> dict[str, Any] | None:
    """Run binary prediction. Returns raw prediction details or None on failure."""
    if ref.pipeline is None:
        return None
    try:
        pred = ref.pipeline.predict(features_df)
        proba = None
        if hasattr(ref.pipeline, "predict_proba"):
            try:
                proba = ref.pipeline.predict_proba(features_df)
            except Exception:
                proba = None
        result: dict[str, Any] = {
            "prediction": int(pred[0]),
            "prediction_label": "ATTACK" if int(pred[0]) == 1 else "BENIGN",
        }
        if proba is not None and proba.shape[1] >= 2:
            result["probability_attack"] = float(proba[0][1])
            result["probability_benign"] = float(proba[0][0])
            result["confidence"] = float(max(proba[0][0], proba[0][1]))
        return result
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}


def _predict_multiclass(
    ref: _ModelRef, features_df: pd.DataFrame, attack_categories: list[str]
) -> dict[str, Any] | None:
    """Run multiclass prediction. Returns raw prediction details or None on failure."""
    if ref.pipeline is None:
        return None
    try:
        pred = ref.pipeline.predict(features_df)
        proba = None
        if hasattr(ref.pipeline, "predict_proba"):
            try:
                proba = ref.pipeline.predict_proba(features_df)
            except Exception:
                proba = None
        pred_index = int(pred[0])
        class_labels = ref.classes if ref.classes is not None else list(range(len(attack_categories)))
        label = class_labels[pred_index] if pred_index < len(class_labels) else str(pred_index)
        try:
            label_str = str(UNSW_ATTACK_CATEGORIES[int(label)])
        except (ValueError, IndexError):
            label_str = str(label)
        result: dict[str, Any] = {
            "prediction": pred_index,
            "prediction_label": label_str,
        }
        if proba is not None and proba.shape[1] > pred_index:
            result["probability"] = float(proba[0][pred_index])
            result["confidence"] = float(proba[0][pred_index])
            all_probs = {}
            for i, p in enumerate(proba[0]):
                cls = class_labels[i] if i < len(class_labels) else i
                try:
                    cls_name = str(UNSW_ATTACK_CATEGORIES[int(cls)])
                except (ValueError, IndexError):
                    cls_name = str(cls)
                all_probs[cls_name] = float(p)
            result["class_probabilities"] = all_probs
        return result
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}


# ---------------------------------------------------------------------------
# Rule-based detectors
# ---------------------------------------------------------------------------

def _detect_traffic_volume_anomaly(features: dict[str, Any]) -> dict[str, Any] | None:
    """Flag unusually high traffic volume in a single flow.

    Supports both CICIDS2017 columns (Total Fwd/Backward Packets) and
    UNSW-NB15 columns (spkts/dpkts).
    """
    fwd = features.get("Total Fwd Packets", features.get("spkts"))
    bwd = features.get("Total Backward Packets", features.get("dpkts"))
    try:
        fwd_val = float(fwd) if fwd is not None else 0.0
        bwd_val = float(bwd) if bwd is not None else 0.0
    except (TypeError, ValueError):
        return None
    total = fwd_val + bwd_val
    if total > TRAFFIC_VOLUME_HIGH_PACKETS:
        return {
            "observation": "unusual_traffic_volume",
            "detail": (
                f"Total packets ({total:.0f}) exceeds threshold "
                f"({TRAFFIC_VOLUME_HIGH_PACKETS})."
            ),
            "total_packets": total,
            "fwd_packets": fwd_val,
            "bwd_packets": bwd_val,
            "threshold": TRAFFIC_VOLUME_HIGH_PACKETS,
        }
    return None


def _detect_flow_rate_anomaly(features: dict[str, Any]) -> dict[str, Any] | None:
    """Flag abnormally high packet rate or very low inter-arrival time."""
    rate = features.get("Flow Packets/s")
    iat = features.get("Flow IAT Mean")
    observations: list[str] = []
    detail_parts: list[str] = []
    try:
        rate_val = float(rate) if rate is not None else None
    except (TypeError, ValueError):
        rate_val = None
    try:
        iat_val = float(iat) if iat is not None else None
    except (TypeError, ValueError):
        iat_val = None
    if rate_val is not None and rate_val > FLOW_RATE_HIGH_PACKETS_PER_SEC:
        observations.append("high_packet_rate")
        detail_parts.append(
            f"Flow Packets/s ({rate_val:.1f}) exceeds threshold "
            f"({FLOW_RATE_HIGH_PACKETS_PER_SEC:.0f})."
        )
    if iat_val is not None and not math.isnan(iat_val) and iat_val < FLOW_IAT_LOW_MICROSECONDS:
        observations.append("low_interarrival_time")
        detail_parts.append(
            f"Flow IAT Mean ({iat_val:.1f} microseconds) is below threshold "
            f"({FLOW_IAT_LOW_MICROSECONDS:.0f} microseconds), indicating rapid packets."
        )
    if not observations:
        return None
    return {
        "observation": "abnormal_flow_rate",
        "detail": " ".join(detail_parts),
        "observations": observations,
        "flow_packets_per_sec": rate_val,
        "flow_iat_mean_microseconds": iat_val,
        "rate_threshold": FLOW_RATE_HIGH_PACKETS_PER_SEC,
        "iat_threshold_microseconds": FLOW_IAT_LOW_MICROSECONDS,
    }


def _detect_protocol_port_anomaly(features: dict[str, Any]) -> dict[str, Any] | None:
    """Flag unusual protocol or port activity."""
    observations: list[str] = []
    detail_parts: list[str] = []

    proto = features.get("Protocol")
    proto_num = None
    try:
        proto_num = int(proto) if proto is not None else None
    except (TypeError, ValueError):
        proto_num = None
    if proto_num is not None and proto_num not in VALID_PROTOCOLS:
        observations.append("unusual_protocol")
        detail_parts.append(
            f"Protocol {proto_num} is not one of the common protocols "
            f"{sorted(VALID_PROTOCOLS)}."
        )

    for port_key in ("source_port", "destination_port"):
        port_val = features.get(port_key)
        port_num = None
        try:
            port_num = int(port_val) if port_val is not None else None
        except (TypeError, ValueError):
            port_num = None
        if port_num is not None:
            if port_num < 1 or port_num > 65535:
                observations.append("invalid_port")
                detail_parts.append(
                    f"{port_key} ({port_num}) is outside valid port range 1-65535."
                )
            elif port_num <= PRIVILEGED_PORT_MAX:
                if port_num in COMMON_PORTS:
                    continue
                observations.append("privileged_port")
                detail_parts.append(
                    f"{port_key} ({port_num}) is a privileged port (<= {PRIVILEGED_PORT_MAX})."
                )
            elif port_num >= EPHEMERAL_PORT_MIN:
                observations.append("ephemeral_port")
                detail_parts.append(
                    f"{port_key} ({port_num}) is an ephemeral port (>= {EPHEMERAL_PORT_MIN})."
                )

    if not observations:
        return None
    return {
        "observation": "unusual_protocol_port",
        "detail": " ".join(detail_parts),
        "observations": observations,
        "protocol": proto_num,
        "valid_protocols": sorted(VALID_PROTOCOLS),
    }


def _detect_connection_pattern_anomaly(
    features: dict[str, Any], all_features: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """Flag repeated connection patterns across multiple flow records.

    Looks for the same source/destination endpoint pair appearing with
    high frequency, which may indicate scanning or repeated communication.
    """
    src_ip = features.get("source_ip")
    dst_ip = features.get("destination_ip")
    src_port = features.get("source_port")
    dst_port = features.get("destination_port")
    if src_ip is None or dst_ip is None:
        return None

    match_count = 0
    total_packets = 0
    for other in all_features:
        o_src = other.get("source_ip")
        o_dst = other.get("destination_ip")
        if o_src != src_ip or o_dst != dst_ip:
            continue
        o_sport = other.get("source_port")
        o_dport = other.get("destination_port")
        if src_port is not None and o_sport is not None and o_sport != src_port:
            continue
        if dst_port is not None and o_dport is not None and o_dport != dst_port:
            continue
        match_count += 1
        try:
            total_packets += float(other.get("Total Fwd Packets", 0) or 0)
            total_packets += float(other.get("Total Backward Packets", 0) or 0)
        except (TypeError, ValueError):
            pass

    if match_count < 2:
        return None
    return {
        "observation": "repeated_connection_pattern",
        "detail": (
            f"Same endpoint pair ({src_ip}:{src_port} -> {dst_ip}:{dst_port}) "
            f"appears in {match_count} flow records with ~{total_packets:.0f} total packets."
        ),
        "endpoint_pair": f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}",
        "match_count": match_count,
        "total_packets": total_packets,
    }


# ---------------------------------------------------------------------------
# Risk level computation
# ---------------------------------------------------------------------------

def _compute_risk_level(
    ml_prediction: dict[str, Any] | None,
    rule_observations: list[dict[str, Any]],
    dataset_id: str | None,
) -> str:
    """Compute risk level from ML prediction and rule-based observations.

    ML predictions are weighted more heavily, but rule-based anomalies
    can elevate the risk. CICIDS2017 predictions are treated as less
    reliable due to poor benchmark performance.
    """
    risk_score = 0

    # ML-based scoring
    if ml_prediction and "error" not in ml_prediction:
        if dataset_id == "cicids2017":
            # CICIDS2017 model has poor test recall (0.1322); weigh lightly.
            if ml_prediction.get("prediction_label") == "ATTACK":
                risk_score += 2  # weak signal
            prob = ml_prediction.get("probability_attack")
            if prob is not None and prob >= 0.8:
                risk_score += 1
        elif dataset_id == "unsw-nb15":
            if ml_prediction.get("prediction_label") == "ATTACK":
                risk_score += 3
            prob = ml_prediction.get("probability_attack")
            if prob is not None and prob >= 0.8:
                risk_score += 2
    elif ml_prediction and "error" in ml_prediction:
        # Model load/prediction failure reduces confidence but doesn't raise risk.
        pass

    # Rule-based scoring
    for obs in rule_observations:
        ob_type = obs.get("observation", "")
        if ob_type == "unusual_traffic_volume":
            risk_score += 1
        elif ob_type == "abnormal_flow_rate":
            risk_score += 2
        elif ob_type in ("unusual_protocol_port", "repeated_connection_pattern"):
            risk_score += 1

    if risk_score >= 5:
        return "critical"
    if risk_score >= 4:
        return "high"
    if risk_score >= 2:
        return "medium"
    if risk_score >= 1:
        return "low"
    return "benign"


# ---------------------------------------------------------------------------
# Main analysis entry point
# ---------------------------------------------------------------------------

def analyze_flow(
    features: dict[str, Any],
    dataset_id: str,
    task: str = "binary",
    all_features: list[dict[str, Any]] | None = None,
) -> BehaviorAnalysisResult:
    """Analyze a single flow record for behavioral anomalies.

    Parameters
    ----------
    features : dict
        Feature values keyed by column name. Must match the expected schema
        for the given dataset_id/task.
    dataset_id : str
        "cicids2017" or "unsw-nb15".
    task : str
        "binary" or "multiclass" (multiclass only for unsw-nb15).
    all_features : list of dict, optional
        Additional flow records for connection-pattern detection.

    Returns
    -------
    BehaviorAnalysisResult
        Explainable result with category, risk level, evidence, explanation,
        and limitations.
    """
    analyzed_at = datetime.now(timezone.utc).isoformat()
    all_features = all_features or []
    limitations: list[str] = []
    rule_observations: list[dict[str, Any]] = []

    # --- Schema validation ---
    if dataset_id == "cicids2017":
        expected_columns = list(CICIDS_FEATURE_COLUMNS)
        limitations.append(
            "CICIDS2017 model is experimental: held-out test attack recall "
            "is approximately 0.1322. Predictions are unvalidated and should "
            "not be treated as confirmation of an attack."
        )
        limitations.append(
            "CICIDS2017 supports binary classification only (BENIGN vs ATTACK)."
        )
        if task != "binary":
            raise ValueError("CICIDS2017 supports binary classification only.")
    elif dataset_id == "unsw-nb15":
        expected_columns = list(UNSW_FEATURE_COLUMNS)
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
    else:
        raise ValueError(f"Unknown dataset_id: {dataset_id!r}")

    # --- Rule-based detection ---
    traffic_obs = _detect_traffic_volume_anomaly(features)
    if traffic_obs:
        rule_observations.append(traffic_obs)

    rate_obs = _detect_flow_rate_anomaly(features)
    if rate_obs:
        rule_observations.append(rate_obs)

    proto_obs = _detect_protocol_port_anomaly(features)
    if proto_obs:
        rule_observations.append(proto_obs)

    pattern_obs = _detect_connection_pattern_anomaly(features, all_features)
    if pattern_obs:
        rule_observations.append(pattern_obs)

    # --- ML prediction ---
    ml_prediction = None
    model_used = None
    dataset_used = None
    probability = None
    confidence = None

    try:
        ref = _REGISTRY.get_model(dataset_id, task)
    except Exception as exc:  # noqa: BLE001
        ref = None
        limitations.append(f"Model registry error: {type(exc).__name__}: {exc}")

    if ref is not None and ref.loaded and ref.pipeline is not None:
        model_used = f"{dataset_id}/{task}/{ref.algorithm}"
        dataset_used = dataset_id
        try:
            features_df = _as_dataframe(features, expected_columns)
            if task == "binary":
                ml_prediction = _predict_binary(ref, features_df)
            else:
                ml_prediction = _predict_multiclass(
                    ref, features_df, list(UNSW_ATTACK_CATEGORIES)
                )
            if ml_prediction:
                probability = ml_prediction.get("probability") or ml_prediction.get("probability_attack")
                confidence = ml_prediction.get("confidence")
        except Exception as exc:  # noqa: BLE001
            ml_prediction = {"error": f"{type(exc).__name__}: {exc}"}
            limitations.append(f"ML prediction failed: {type(exc).__name__}: {exc}")
    elif ref is not None and not ref.loaded:
        limitations.append(
            f"Model could not be loaded: {ref.load_error or 'unknown error'}. "
            "Rule-based analysis only."
        )
    else:
        limitations.append(
            f"No trained Phase 2 model found for dataset_id={dataset_id}, "
            f"task={task}. Rule-based analysis only."
        )

    # --- Behavior category ---
    behavior_category = "normal"
    if ml_prediction and "error" not in ml_prediction:
        if task == "binary" and ml_prediction.get("prediction_label") == "ATTACK":
            behavior_category = "suspicious"
        elif task == "multiclass" and ml_prediction.get("prediction_label") not in (None, "Normal"):
            behavior_category = "suspicious"
    if rule_observations:
        if behavior_category == "normal":
            behavior_category = "anomalous"
        else:
            behavior_category = "suspicious"

    # --- Risk level ---
    risk_level = _compute_risk_level(ml_prediction, rule_observations, dataset_id)

    # --- Evidence ---
    evidence = {
        "feature_count": len(expected_columns),
        "features_present": sum(
            1 for c in expected_columns if features.get(c) is not None
        ),
        "rule_observation_count": len(rule_observations),
        "ml_available": ml_prediction is not None,
    }
    if ml_prediction:
        evidence["ml_prediction"] = ml_prediction
    if rule_observations:
        evidence["rule_observations"] = rule_observations

    # --- Explanation ---
    explanation_parts: list[str] = []
    if behavior_category == "normal":
        explanation_parts.append("No behavioral anomalies detected.")
    else:
        explanation_parts.append(f"Behavior classified as: {behavior_category}.")
    if rule_observations:
        obs_descriptions = "; ".join(o.get("detail", "") for o in rule_observations)
        explanation_parts.append(f"Rule-based observations: {obs_descriptions}.")
    if ml_prediction and "error" not in ml_prediction:
        if task == "binary":
            label = ml_prediction.get("prediction_label", "unknown")
            prob = ml_prediction.get("probability_attack")
            prob_str = f" (attack probability {prob:.3f})" if prob is not None else ""
            explanation_parts.append(f"ML prediction: {label}{prob_str}.")
        else:
            label = ml_prediction.get("prediction_label", "unknown")
            prob = ml_prediction.get("probability")
            prob_str = f" (probability {prob:.3f})" if prob is not None else ""
            explanation_parts.append(f"ML predicted class: {label}{prob_str}.")
    if dataset_id == "cicids2017":
        explanation_parts.append(
            "CICIDS2017 predictions are experimental and unvalidated "
            "(test attack recall ~0.1322). Do not treat as attack confirmation."
        )
    explanation = " ".join(explanation_parts)

    return BehaviorAnalysisResult(
        behavior_category=behavior_category,
        risk_level=risk_level,
        evidence=evidence,
        explanation=explanation,
        dataset_used=dataset_used,
        model_used=model_used,
        confidence=confidence,
        probability=probability,
        ml_prediction=ml_prediction,
        rule_based_observations=rule_observations,
        limitations=limitations,
        analyzed_at=analyzed_at,
    )


def analyze_flows(
    features_list: list[dict[str, Any]],
    dataset_id: str,
    task: str = "binary",
) -> list[BehaviorAnalysisResult]:
    """Analyze multiple flow records in batch.

    Connection-pattern detection uses the full batch context.
    """
    return [
        analyze_flow(f, dataset_id, task=task, all_features=features_list)
        for f in features_list
    ]


def get_available_models() -> dict[str, Any]:
    """Return information about available Phase 2 models without loading them."""
    runs = read_run_history(settings=get_ai_detection_settings())
    available: dict[str, Any] = {}
    for run in runs:
        if run.get("status") != "completed":
            continue
        dataset_id = run.get("dataset_id")
        task = run.get("target_type")
        selected = run.get("selected_model")
        if not dataset_id or not task or not selected:
            continue
        key = f"{dataset_id}/{task}"
        run_id = run.get("run_id")
        results = run.get("results") or []
        settings = get_ai_detection_settings()
        artifact_path = None
        for r in results:
            if r.get("algorithm") == selected and r.get("artifact_path"):
                artifact_path = resolve_artifact_path(settings, dataset_id, task, r.get("artifact_path"))
                if artifact_path:
                    break
        if not artifact_path and run_id:
            artifact_path = resolve_artifact_path(
                settings, dataset_id, task, None, fallback_name=f"{run_id}_{selected}.joblib"
            )
        available[key] = {
            "dataset_id": dataset_id,
            "task": task,
            "selected_algorithm": selected,
            "artifact_path": artifact_path,
            "run_id": run.get("run_id"),
        }
    return available
