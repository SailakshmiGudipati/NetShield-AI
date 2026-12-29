"""Dataset registry and training configuration for Module 7 (Phase 1).

This module is read-only with respect to data: it describes each dataset,
its location/availability, expected files, feature and label information, and
the (future) training configuration. It does not train models and does not
modify any source files.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _local_appdata_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local)
    return Path.home() / ".local" / "share"


# Module 7 root (outside the Git checkout).
AIDETECTION_ROOT = _local_appdata_dir() / "NetShieldAI" / "AIDetection"
HISTORY_DIR = AIDETECTION_ROOT / "training_history"


def _env_dir(env_var: str, default: Path) -> Path:
    """Resolve a directory from an environment variable, falling back to default.

    When the variable is unset or empty, the existing default (typically the
    Windows LOCALAPPDATA-based path) is used unchanged.
    """
    value = os.environ.get(env_var)
    if value:
        return Path(value).expanduser()
    return default


def _safe_component(value: str) -> str:
    """Return a single safe path component (no separators, no traversal).

    Rejects '', '.', '..', and any path separators. Used to confine fallback
    artifact resolution to the configured models directory.
    """
    candidate = (value or "").strip()
    if not candidate or candidate in {".", ".."}:
        raise ValueError("unsafe path component")
    if "/" in candidate or "\\" in candidate:
        raise ValueError("path separators not allowed in component")
    if candidate.startswith("~"):
        raise ValueError("tilde expansion not allowed in component")
    return candidate


def _is_within(base: Path, candidate: Path) -> bool:
    """True if candidate is base itself or located underneath base (after resolution)."""
    try:
        base_r = base.resolve()
        cand_r = candidate.resolve()
    except OSError:
        return False
    return cand_r == base_r or base_r in cand_r.parents


def portable_artifact_path(dataset_id: str, task: str, run_id: str, algorithm: str) -> str:
    """Return the portable (models-dir-relative) reference for a trained artifact.

    Newly saved training records use this relative form so the models directory
    can be moved to another machine. Format: ``<dataset>/<task>/<run_id>_<algorithm>.joblib``.
    """
    return f"{dataset_id}/{task}/{run_id}_{algorithm}.joblib"


def resolve_artifact_path(
    settings: "AIDetectionSettings",
    dataset_id: str,
    task: str,
    stored_path: str | None,
    fallback_name: str | None = None,
) -> str | None:
    """Resolve a stored artifact reference to an existing file path.

    Resolution strategy (never raises; returns None if not found):
      1. ``stored_path`` absolute and existing -> use it as-is (local backward
         compatibility for legacy absolute Windows paths).
      2. ``stored_path`` relative -> resolve under ``settings.models_dir``.
      3. ``stored_path`` absolute but missing -> fall back to
         ``models_dir/<dataset>/<task>/<basename>``.
      4. ``fallback_name`` -> ``models_dir/<dataset>/<task>/<fallback_name>``.

    Fallback resolution (steps 2-4) is confined to ``settings.models_dir``:
    path traversal and references outside the models directory are rejected and
    return None. The dataset and task components are sanitized to prevent
    traversal, and every fallback candidate must resolve inside models_dir.
    """
    models_dir = Path(settings.models_dir)
    try:
        safe_dataset = _safe_component(dataset_id)
        safe_task = _safe_component(task)
    except ValueError:
        return None

    if stored_path:
        stored = Path(stored_path)
        if stored.is_absolute():
            if stored.exists():
                # Legacy absolute path exists locally -> use it (backward compat).
                return str(stored)
            # Missing absolute -> confined fallback under models_dir using its name.
            candidate = (models_dir / safe_dataset / safe_task / stored.name).resolve()
            if _is_within(models_dir, candidate) and candidate.exists():
                return str(candidate)
        else:
            # Relative reference -> resolve under models_dir, guard traversal.
            candidate = (models_dir / stored).resolve()
            if _is_within(models_dir, candidate) and candidate.exists():
                return str(candidate)

    if fallback_name:
        try:
            safe_fallback = _safe_component(fallback_name)
        except ValueError:
            return None
        candidate = (models_dir / safe_dataset / safe_task / safe_fallback).resolve()
        if _is_within(models_dir, candidate) and candidate.exists():
            return str(candidate)

    return None


@dataclass(frozen=True)
class AIDetectionSettings:
    """Filesystem locations for Module 7. Read-only; never modified by validation."""

    cicids_archive: Path = field(
        default_factory=lambda: Path(
            os.environ.get(
                "NETSHIELD_CICIDS2017_ARCHIVE",
                str(_local_appdata_dir() / "NetShieldAI" / "IntrusionPrediction" / "datasets" / "archive (2).zip"),
            )
        )
    )
    unsw_dataset_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get(
                "NETSHIELD_UNSW_NB15_DIR",
                str(_local_appdata_dir() / "NetShieldAI" / "IntrusionPrediction" / "datasets" / "UNSW-NB15"),
            )
        )
    )
    history_dir: Path = field(default_factory=lambda: _env_dir("NETSHIELD_AI_DETECTION_HISTORY_DIR", HISTORY_DIR))
    models_dir: Path = field(
        default_factory=lambda: _env_dir(
            "NETSHIELD_AI_DETECTION_MODELS_DIR",
            _local_appdata_dir() / "NetShieldAI" / "AIDetection" / "models",
        )
    )

    def resolved(self) -> "AIDetectionSettings":
        return AIDetectionSettings(
            cicids_archive=Path(self.cicids_archive),
            unsw_dataset_dir=Path(self.unsw_dataset_dir),
            history_dir=Path(self.history_dir),
            models_dir=Path(self.models_dir),
        )


# UNSW-NB15 partition mapping. The Kaggle copy has REVERSED filenames relative
# to the official partition naming. This mapping is explicit and verified:
#   UNSW_NB15_testing-set.csv   = 175,341 rows = ACTUAL TRAINING partition
#   UNSW_NB15_training-set.csv =  82,332 rows = ACTUAL TESTING partition
UNSW_FILE_TRAIN = "UNSW_NB15_testing-set.csv"
UNSW_FILE_TEST = "UNSW_NB15_training-set.csv"
UNSW_EXPECTED_TRAIN_ROWS = 175341
UNSW_EXPECTED_TEST_ROWS = 82332
UNSW_EXPECTED_COLUMNS = 45

# Feature list for UNSW-NB15 (45 columns). The 45th and 44th are the targets.
UNSW_FEATURE_COLUMNS = [
    "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload", "sloss", "dloss", "sinpkt",
    "dinpkt", "sjit", "djit", "swin", "stcpb", "dtcpb", "dwin", "tcprtt",
    "synack", "ackdat", "smean", "dmean", "trans_depth", "response_body_len",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd",
    "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst", "is_sm_ips_ports",
]
UNSW_ID_COLUMN = "id"
UNSW_BINARY_TARGET = "label"
UNSW_MULTICLASS_TARGET = "attack_cat"

# CICIDS2017 feature schema (matches Module 4 / intrusion_ml.py FEATURE_COLUMNS).
CICIDS_FEATURE_COLUMNS = [
    "Protocol", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Flow Packets/s", "Flow IAT Mean",
]
CICIDS_LABEL_COLUMN = "Label"

# Attack categories in UNSW-NB15 (multiclass target).
UNSW_ATTACK_CATEGORIES = [
    "Normal", "Generic", "Exploits", "Fuzzers", "DoS", "Reconnaissance",
    "Analysis", "Backdoor", "Shellcode", "Worms",
]

# Categorical columns and their expected token families (for validation guidance).
UNSW_CATEGORICAL_COLUMNS = {
    "proto": "IP protocol (tcp/udp/icmp/arp/...); high cardinality",
    "service": "service name or '-' (13 values)",
    "state": "connection state (7-9 values)",
}


@dataclass(frozen=True)
class DatasetConfig:
    dataset_id: str
    display_name: str
    kind: str  # "zip_archive" | "directory"
    location: Path
    expected_files: list[str]
    feature_columns: list[str]
    id_column: str | None
    binary_target: str | None
    multiclass_target: str | None
    labels: dict[str, int] = field(default_factory=dict)
    description: str = ""
    notes: list[str] = field(default_factory=list)

    def expected_file_present(self, filename: str) -> bool:
        return (self.location / filename).exists()


@dataclass(frozen=True)
class DatasetRegistry:
    cicids2017: DatasetConfig
    unsw_nb15: DatasetConfig

    def get(self, dataset_id: str) -> DatasetConfig | None:
        key = (dataset_id or "").strip().lower()
        if key in {"cicids2017", "cicids", "cicids_2017"}:
            return self.cicids2017
        if key in {"unsw-nb15", "unsw_nb15", "unsw", "unsw_nb15_15"}:
            return self.unsw_nb15
        return None

    def ids(self) -> list[str]:
        return ["cicids2017", "unsw-nb15"]


def get_dataset_registry(settings: AIDetectionSettings | None = None) -> DatasetRegistry:
    settings = settings or get_ai_detection_settings()
    cicids = DatasetConfig(
        dataset_id="cicids2017",
        display_name="CICIDS2017",
        kind="zip_archive",
        location=settings.cicids_archive,
        expected_files=["archive (2).zip"],
        feature_columns=list(CICIDS_FEATURE_COLUMNS),
        id_column=None,
        binary_target="BENIGN vs ATTACK",
        multiclass_target=None,
        labels={"BENIGN": 0, "ATTACK": 1},
        description=(
            "CICIDS2017 (Kaggle v3 parquet members or official CSV). Reuses the existing "
            "Module 4 loader/preprocessing. Weekday-grouped splits; binary BENIGN vs ATTACK."
        ),
        notes=[
            "Uses the existing Module 4 loader (intrusion_ml.load_cicids_archive).",
            "Model artifacts are stored outside the repo and are NOT overwritten here.",
        ],
    )
    unsw = DatasetConfig(
        dataset_id="unsw-nb15",
        display_name="UNSW-NB15",
        kind="directory",
        location=settings.unsw_dataset_dir,
        expected_files=[UNSW_FILE_TRAIN, UNSW_FILE_TEST, "NUSW-NB15_features.csv"],
        feature_columns=list(UNSW_FEATURE_COLUMNS),
        id_column=UNSW_ID_COLUMN,
        binary_target=UNSW_BINARY_TARGET,
        multiclass_target=UNSW_MULTICLASS_TARGET,
        labels={"Normal": 0, **{c: 1 for c in UNSW_ATTACK_CATEGORIES if c != "Normal"}},
        description=(
            "UNSW-NB15 (45 columns). Binary target: label (0/1). Multiclass target: attack_cat "
            "(10 categories). The Kaggle copy has REVERSED filenames: UNSW_NB15_testing-set.csv "
            "(175,341 rows) is the ACTUAL training partition; UNSW_NB15_training-set.csv "
            "(82,332 rows) is the ACTUAL testing partition."
        ),
        notes=[
            "UNSW_NB15_testing-set.csv = 175,341 rows = actual TRAINING partition.",
            "UNSW_NB15_training-set.csv = 82,332 rows = actual TESTING partition.",
            "Do not rename original files; the mapping is enforced in code.",
            "Exclude 'id' from features; use 'label' (binary) and 'attack_cat' (multiclass).",
        ],
    )
    return DatasetRegistry(cicids2017=cicids, unsw_nb15=unsw)


def get_ai_detection_settings() -> AIDetectionSettings:
    return AIDetectionSettings().resolved()


# ---------------------------------------------------------------------------
# Training configuration (future-proof; not used to train in Phase 1)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TrainingConfig:
    dataset_id: str
    target_type: str  # "binary" | "multiclass"
    algorithms: list[str] = field(default_factory=list)  # e.g. ["logistic_regression"]
    random_seed: int = 42
    cross_validation_folds: int = 5
    test_size: float = 0.2
    stratify: bool = True
    evaluation_metrics: list[str] = field(
        default_factory=lambda: [
            "accuracy", "precision", "recall", "f1_score", "roc_auc", "pr_auc",
        ]
    )
    preprocessing: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def validate(self) -> list[str]:
        errors: list[str] = []
        if self.target_type not in {"binary", "multiclass"}:
            errors.append("target_type must be 'binary' or 'multiclass'.")
        if not self.algorithms:
            errors.append("At least one algorithm must be specified.")
        if self.cross_validation_folds < 2:
            errors.append("cross_validation_folds must be >= 2.")
        if not (0.0 < self.test_size < 1.0):
            errors.append("test_size must be between 0 and 1.")
        return errors


def get_default_training_config(dataset_id: str) -> TrainingConfig:
    """Default (future) configuration. No training is performed by this helper."""
    if dataset_id in {"cicids2017", "cicids", "cicids_2017"}:
        return TrainingConfig(
            dataset_id="cicids2017",
            target_type="binary",
            algorithms=["logistic_regression"],  # existing Module 4 baseline
            notes=["Phase 1 default only; no training is performed."],
        )
    if dataset_id in {"unsw-nb15", "unsw_nb15", "unsw"}:
        return TrainingConfig(
            dataset_id="unsw-nb15",
            target_type="binary",
            algorithms=["logistic_regression"],
            notes=[
                "Phase 1 default only; no training is performed.",
                "UNSW filenames are reversed; the loader enforces the verified mapping.",
            ],
        )
    raise ValueError(f"Unknown dataset_id: {dataset_id!r}")