"""Dataset loaders for Module 7 (Phase 1).

- CICIDS2017: reuses the existing Module 4 loader/preprocessing
  (``app.services.intrusion_ml.load_cicids_archive``). It does NOT modify
  Module 4 behavior or artifacts.
- UNSW-NB15: uses the VERIFIED reversed-filename mapping:
    UNSW_NB15_testing-set.csv   (175,341 rows) = ACTUAL TRAINING partition
    UNSW_NB15_training-set.csv   ( 82,332 rows) = ACTUAL TESTING partition
  Original files are never renamed or modified.

No models are trained here. Loaders return a DatasetLoadResult with raw
features/labels/attack categories plus a data-quality snapshot.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd
import numpy as np

from .config import (
    CICIDS_FEATURE_COLUMNS,
    UNSW_BINARY_TARGET,
    UNSW_EXPECTED_TEST_ROWS,
    UNSW_EXPECTED_TRAIN_ROWS,
    UNSW_FEATURE_COLUMNS,
    UNSW_ID_COLUMN,
    UNSW_MULTICLASS_TARGET,
    UNSW_FILE_TEST,
    UNSW_FILE_TRAIN,
)
from .config import AIDetectionSettings, get_ai_detection_settings


class DatasetLoadError(RuntimeError):
    """Raised when a dataset cannot be located, read, or validated structurally."""


@dataclass
class DatasetLoadResult:
    dataset_id: str
    split: str  # "train" | "test" | "full"
    features: pd.DataFrame
    binary_labels: pd.Series | None
    multiclass_labels: pd.Series | None
    feature_columns: list[str]
    id_column: str | None
    data_quality: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def _ensure_parent_readable(path: Path) -> None:
    if not path.exists():
        raise DatasetLoadError(f"Path does not exist: {path}")
    if not path.is_dir() and not path.is_file():
        raise DatasetLoadError(f"Path is not a file or directory: {path}")


def load_cicids2017(
    settings: AIDetectionSettings | None = None,
    *,
    split: str = "full",
) -> DatasetLoadResult:
    """Load CICIDS2017 by reusing the existing Module 4 loader.

    This phase does not train models. It returns the already-prepared feature
    matrix, binary target, raw labels, and a data-quality snapshot.
    """
    from app.services import intrusion_ml  # lazy import to avoid heavy dependencies at collection time

    settings = settings or get_ai_detection_settings()
    archive = settings.cicids_archive
    if not archive.exists():
        raise DatasetLoadError(f"CICIDS2017 archive not found: {archive}")
    if not archive.is_file():
        raise DatasetLoadError(f"CICIDS2017 archive is not a file: {archive}")

    try:
        features, target, raw_labels, groups, group_names, data_quality = intrusion_ml.load_cicids_archive(archive)
    except Exception as exc:  # noqa: BLE001 - surface a clear dataset error
        raise DatasetLoadError(f"Failed to load CICIDS2017 archive {archive}: {exc}") from exc

    # The Module 4 loader returns a numpy feature matrix; wrap it in a DataFrame
    # with the documented feature columns so downstream code (and validation) is
    # consistent. This does not modify Module 4 behavior.
    if isinstance(features, pd.DataFrame):
        feature_frame = features
        feature_columns = list(feature_frame.columns)
    else:
        feature_columns = list(CICIDS_FEATURE_COLUMNS)
        if getattr(features, "shape", (0, 0))[1] != len(feature_columns):
            raise DatasetLoadError(
                f"CICIDS2017 feature matrix has {getattr(features, 'shape', (0, 0))[1]} columns; "
                f"expected {len(feature_columns)}."
            )
        feature_frame = pd.DataFrame(np.asarray(features), columns=feature_columns)

    # Normalize the binary target to a Series regardless of loader output type.
    if isinstance(target, pd.Series):
        binary_labels = target
    else:
        binary_labels = pd.Series(np.asarray(target), name="label", dtype="int64")

    result = DatasetLoadResult(
        dataset_id="cicids2017",
        split=split,
        features=feature_frame,
        binary_labels=binary_labels,
        multiclass_labels=None,  # CICIDS baseline is binary only
        feature_columns=feature_columns,
        id_column=None,
        data_quality=data_quality,
        warnings=[
            "CICIDS2017 is binary (BENIGN vs ATTACK); multiclass attack types are not represented in the baseline feature set.",
        ],
    )
    _validate_cicids_result(result)
    return result


def _validate_cicids_result(result: DatasetLoadResult) -> None:
    if result.features is None or result.features.shape[1] == 0:
        raise DatasetLoadError("CICIDS2017 loader returned no feature columns.")
    if result.binary_labels is None or len(result.binary_labels) != len(result.features):
        raise DatasetLoadError("CICIDS2017 feature/label row counts do not match.")
    missing = [c for c in result.feature_columns if c not in result.features.columns]
    if missing:
        raise DatasetLoadError(f"CICIDS2017 features missing expected columns: {missing[:5]}")


def _read_unsw_split(filename: str, split: str) -> tuple[pd.DataFrame, pd.Series | None, pd.Series | None]:
    path = Path(get_ai_detection_settings().unsw_dataset_dir) / filename
    if not path.exists():
        raise DatasetLoadError(f"UNSW-NB15 file not found: {path}")
    if not path.is_file():
        raise DatasetLoadError(f"UNSW-NB15 path is not a file: {path}")
    try:
        df = pd.read_csv(path, low_memory=False, encoding="utf-8", on_bad_lines="skip")
    except Exception as exc:  # noqa: BLE001
        raise DatasetLoadError(f"Failed to read UNSW-NB15 file {filename}: {exc}") from exc

    # Normalize the label column name (files use 'label'; be explicit).
    label_col = None
    for candidate in ("label", "Label"):
        if candidate in df.columns:
            label_col = candidate
            break
    if label_col is None:
        raise DatasetLoadError(f"UNSW-NB15 file {filename} has no 'label'/'Label' column.")

    feature_cols = [c for c in df.columns if c not in (UNSW_ID_COLUMN, label_col, UNSW_MULTICLASS_TARGET)]
    features = df[feature_cols].copy()
    binary = df[label_col]
    multiclass = df.get(UNSW_MULTICLASS_TARGET)
    return features, binary, multiclass


def load_unsw_nb15(
    settings: AIDetectionSettings | None = None,
    *,
    split: str = "full",
) -> DatasetLoadResult:
    """Load UNSW-NB15 using the verified reversed-filename mapping.

    Training partition: UNSW_NB15_testing-set.csv   (175,341 rows)
    Testing  partition: UNSW_NB15_training-set.csv   ( 82,332 rows)
    """
    settings = settings or get_ai_detection_settings()
    dataset_dir = settings.unsw_dataset_dir
    if not dataset_dir.exists():
        raise DatasetLoadError(f"UNSW-NB15 dataset directory not found: {dataset_dir}")
    if not dataset_dir.is_dir():
        raise DatasetLoadError(f"UNSW-NB15 path is not a directory: {dataset_dir}")

    # Determine which file to load based on the requested split, using the
    # verified mapping. 'full' loads the training partition by default so the
    # caller can also load the test partition explicitly via split='test'.
    if split == "test":
        filename = UNSW_FILE_TEST  # 82,332 = testing partition
    elif split in {"train", "full"}:
        filename = UNSW_FILE_TRAIN  # 175,341 = training partition
    else:
        raise DatasetLoadError(f"Unknown UNSW-NB15 split: {split!r} (expected 'train', 'test' or 'full')")

    expected_rows = UNSW_EXPECTED_TRAIN_ROWS if filename == UNSW_FILE_TRAIN else UNSW_EXPECTED_TEST_ROWS
    features, binary, multiclass = _read_unsw_split(filename, split)

    # Structural validation: the 45-column file yields 40 features (id/label/
    # attack_cat excluded). Expect exactly len(UNSW_FEATURE_COLUMNS) features.
    if len(features.columns) != len(UNSW_FEATURE_COLUMNS):
        raise DatasetLoadError(
            f"UNSW-NB15 file {filename} has {len(features.columns)} feature columns; "
            f"expected {len(UNSW_FEATURE_COLUMNS)}."
        )
    if UNSW_ID_COLUMN in features.columns:
        raise DatasetLoadError(f"UNSW-NB15 'id' must not be a feature (found in {filename}).")

    if binary is None or len(binary) != len(features):
        raise DatasetLoadError(f"UNSW-NB15 label/feature row mismatch in {filename}.")

    if len(features) != expected_rows:
        # Do not hard-fail on unexpected row counts, but record a warning and
        # still return; validation reports the discrepancy clearly.
        warning = (
            f"UNSW-NB15 {filename} has {len(features)} rows; expected {expected_rows} "
            f"for the verified mapping. Check the file/filename mapping."
        )
    else:
        warning = None

    data_quality = _unsw_data_quality(features, binary, multiclass, filename)
    result = DatasetLoadResult(
        dataset_id="unsw-nb15",
        split=split,
        features=features,
        binary_labels=binary,
        multiclass_labels=multiclass,
        feature_columns=list(features.columns),
        id_column=UNSW_ID_COLUMN,
        data_quality=data_quality,
        warnings=[w for w in (warning,) if w],
    )
    _validate_unsw_result(result)
    return result


def _unsw_data_quality(
    features: pd.DataFrame,
    binary: pd.Series,
    multiclass: pd.Series | None,
    filename: str,
) -> dict[str, Any]:
    numeric = features.select_dtypes("number")
    inf_count = 0
    negative_count = 0
    for column in numeric.columns:
        values = pd.to_numeric(numeric[column], errors="coerce").to_numpy(dtype="float64", na_value=np.nan)
        inf_count += int(np.isinf(values).sum())
        negative_count += int((values < 0).sum())
    return {
        "file": filename,
        "row_count": int(len(features)),
        "column_count": int(len(features.columns)),
        "feature_columns": list(features.columns),
        "binary_target": UNSW_BINARY_TARGET,
        "multiclass_target": UNSW_MULTICLASS_TARGET,
        "binary_distribution": {str(int(k)): int(v) for k, v in binary.value_counts(dropna=False).sort_index().items()},
        "multiclass_distribution": {
            str(k): int(v) for k, v in multiclass.value_counts(dropna=False).items()
        } if multiclass is not None else {},
        "missing_values_total": int(features.isna().sum().sum()),
        "missing_values_by_column": {
            str(k): int(v) for k, v in features.isna().sum().items() if v
        },
        "infinity_count": inf_count,
        "negative_count": negative_count,
        "id_present_in_features": UNSW_ID_COLUMN in features.columns,
        "excluded_columns": [UNSW_ID_COLUMN, UNSW_BINARY_TARGET, UNSW_MULTICLASS_TARGET],
        "categorical_columns": ["proto", "service", "state"],
    }


def _validate_unsw_result(result: DatasetLoadResult) -> None:
    if result.features is None or result.features.shape[1] == 0:
        raise DatasetLoadError("UNSW-NB15 loader returned no feature columns.")
    if result.binary_labels is None or len(result.binary_labels) != len(result.features):
        raise DatasetLoadError("UNSW-NB15 feature/label row counts do not match.")
    if UNSW_ID_COLUMN in result.feature_columns:
        raise DatasetLoadError("UNSW-NB15 'id' leaked into model features.")


def load_dataset(
    dataset_id: str,
    *,
    settings: AIDetectionSettings | None = None,
    split: str = "full",
) -> DatasetLoadResult:
    key = (dataset_id or "").strip().lower()
    if key in {"cicids2017", "cicids", "cicids_2017"}:
        return load_cicids2017(settings, split=split)
    if key in {"unsw-nb15", "unsw_nb15", "unsw"}:
        return load_unsw_nb15(settings, split=split)
    raise DatasetLoadError(f"Unknown dataset_id: {dataset_id!r}")