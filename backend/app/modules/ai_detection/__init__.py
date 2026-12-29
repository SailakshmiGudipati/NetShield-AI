"""Module 7 - AI Detection: isolated training infrastructure (Phase 1).

This package is intentionally self-contained. It does NOT train models, does
NOT touch Module 4 model artifacts, and does NOT modify Modules 1-6. Phase 1
provides dataset registry/loaders/validation, a training configuration
structure, and a filesystem-based training-run history foundation. Phase 2
provides algorithm training and comparison. Phase 3 provides behavioral
analysis using trained Phase 2 models and rule-based anomaly detection.
Phase 4 provides prediction workflows with local history and model status.
"""

from .config import (
    AIDetectionSettings,
    DatasetConfig,
    DatasetRegistry,
    TrainingConfig,
    get_ai_detection_settings,
    get_dataset_registry,
    get_default_training_config,
)
from .history import TrainingRunHistory, create_run_id, read_run_history, write_run_record
from .loaders import (
    DatasetLoadError,
    DatasetLoadResult,
    load_cicids2017,
    load_unsw_nb15,
    load_dataset,
)
from .validation import DatasetValidationReport, validate_dataset
from .behavior import (
    BehaviorAnalysisResult,
    analyze_flow,
    analyze_flows,
    get_available_models,
)
from .prediction import (
    BatchPredictionResult,
    ModelStatus,
    PredictionHistory,
    PredictionResult,
    PredictionService,
)

__all__ = [
    "AIDetectionSettings",
    "DatasetConfig",
    "DatasetRegistry",
    "TrainingConfig",
    "get_ai_detection_settings",
    "get_dataset_registry",
    "get_default_training_config",
    "TrainingRunHistory",
    "create_run_id",
    "read_run_history",
    "write_run_record",
    "DatasetLoadError",
    "DatasetLoadResult",
    "load_cicids2017",
    "load_unsw_nb15",
    "load_dataset",
    "DatasetValidationReport",
    "validate_dataset",
    "BehaviorAnalysisResult",
    "analyze_flow",
    "analyze_flows",
    "get_available_models",
    "BatchPredictionResult",
    "ModelStatus",
    "PredictionHistory",
    "PredictionResult",
    "PredictionService",
]