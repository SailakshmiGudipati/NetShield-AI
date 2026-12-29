"""Dataset validation for Module 7 (Phase 1).

Produces a readable, honest validation report for a dataset load: availability,
shape, target distributions, missing/invalid values, class imbalance, feature
and label information. Never invents metrics and never modifies source data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

from .config import DatasetConfig, get_dataset_registry
from .loaders import DatasetLoadError, DatasetLoadResult, load_dataset


@dataclass
class DatasetValidationReport:
    dataset_id: str
    display_name: str
    available: bool
    location: str | None
    loaded: bool
    split: str | None
    shape: tuple[int, int] | None
    feature_columns: list[str] | None
    target_info: dict[str, Any] = field(default_factory=dict)
    missing_values_total: int = 0
    missing_values_by_column: dict[str, int] = field(default_factory=dict)
    infinity_count: int = 0
    negative_count: int = 0
    duplicate_rows: int = 0
    class_imbalance: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_id": self.dataset_id,
            "display_name": self.display_name,
            "available": self.available,
            "location": self.location,
            "loaded": self.loaded,
            "split": self.split,
            "shape": list(self.shape) if self.shape else None,
            "feature_columns": self.feature_columns,
            "target_info": self.target_info,
            "missing_values_total": self.missing_values_total,
            "missing_values_by_column": self.missing_values_by_column,
            "infinity_count": self.infinity_count,
            "negative_count": self.negative_count,
            "duplicate_rows": self.duplicate_rows,
            "class_imbalance": self.class_imbalance,
            "errors": self.errors,
            "warnings": self.warnings,
        }

    def to_text(self) -> str:
        lines: list[str] = []
        lines.append(f"Dataset: {self.display_name} ({self.dataset_id})")
        lines.append(f"  available: {self.available} | loaded: {self.loaded} | split: {self.split}")
        if self.location:
            lines.append(f"  location: {self.location}")
        if self.shape:
            lines.append(f"  shape (rows, cols): {self.shape[0]} x {self.shape[1]}")
        if self.feature_columns is not None:
            lines.append(f"  feature columns: {len(self.feature_columns)}")
        if self.target_info:
            for key, value in self.target_info.items():
                lines.append(f"  {key}: {value}")
        if self.missing_values_total:
            lines.append(f"  missing values: {self.missing_values_total} total")
            for col, count in list(self.missing_values_by_column.items())[:10]:
                lines.append(f"    - {col}: {count}")
        if self.infinity_count:
            lines.append(f"  infinite values: {self.infinity_count}")
        if self.negative_count:
            lines.append(f"  negative values: {self.negative_count}")
        lines.append(f"  duplicate rows: {self.duplicate_rows}")
        if self.class_imbalance:
            lines.append(f"  class imbalance: {self.class_imbalance}")
        for warning in self.warnings:
            lines.append(f"  warning: {warning}")
        for error in self.errors:
            lines.append(f"  error: {error}")
        return "\n".join(lines)


def _imbalance(labels: pd.Series) -> dict[str, Any]:
    counts = labels.value_counts(dropna=False)
    total = int(counts.sum()) if len(counts) else 0
    distribution = {str(k): int(v) for k, v in counts.items()}
    if total == 0:
        return {"distribution": distribution, "ratio": None, "note": "no rows"}
    ratios = (counts / total).to_dict()
    # Report the max class share and whether it is heavily imbalanced.
    max_share = float(max(ratios.values())) if ratios else 0.0
    return {
        "distribution": distribution,
        "ratios": {str(k): round(float(v), 4) for k, v in ratios.items()},
        "majority_class_share": round(max_share, 4),
        "imbalanced": bool(max_share > 0.8),
    }


def validate_dataset(dataset_id: str, *, split: str = "full") -> DatasetValidationReport:
    """Validate a dataset by loading it and summarizing its structure/data quality."""
    registry = get_dataset_registry()
    config = registry.get(dataset_id)
    if config is None:
        return DatasetValidationReport(
            dataset_id=dataset_id,
            display_name=dataset_id,
            available=False,
            location=None,
            loaded=False,
            split=None,
            shape=None,
            feature_columns=None,
            errors=[f"Unknown dataset_id: {dataset_id!r}. Known: {registry.ids()}"],
        )

    available = config.location.exists()
    report = DatasetValidationReport(
        dataset_id=config.dataset_id,
        display_name=config.display_name,
        available=available,
        location=str(config.location),
        loaded=False,
        split=split,
        shape=None,
        feature_columns=None,
    )
    if not available:
        report.errors.append(f"Dataset location not found: {config.location}")
        return report

    # Per-file expected availability (UNSW directory)
    if config.kind == "directory":
        missing = [f for f in config.expected_files if not (config.location / f).exists()]
        if missing:
            report.warnings.append(f"Expected files not found: {missing}")
    elif not config.location.exists():
        report.errors.append(f"Dataset file not found: {config.location}")
        return report

    try:
        result: DatasetLoadResult = load_dataset(dataset_id, split=split)
    except DatasetLoadError as exc:
        report.errors.append(str(exc))
        return report

    report.loaded = True
    report.shape = (int(result.features.shape[0]), int(result.features.shape[1]))
    report.feature_columns = result.feature_columns

    labels_for_report = result.binary_labels
    if result.multiclass_labels is not None:
        # Report both binary and multiclass distributions.
        report.target_info = {
            "binary_target": "label",
            "binary_distribution": _imbalance(result.binary_labels) if result.binary_labels is not None else {},
            "multiclass_target": "attack_cat",
            "multiclass_distribution": _imbalance(result.multiclass_labels) if result.multiclass_labels is not None else {},
        }
    else:
        report.target_info = {
            "binary_target": "BENIGN vs ATTACK",
            "binary_distribution": _imbalance(result.binary_labels) if result.binary_labels is not None else {},
        }

    # Missing / inf / negative / duplicates on the feature frame.
    report.missing_values_total = int(result.features.isna().sum().sum())
    report.missing_values_by_column = {
        str(k): int(v) for k, v in result.features.isna().sum().items() if v
    }
    numeric = result.features.select_dtypes("number")
    inf = 0
    neg = 0
    for column in numeric.columns:
        values = pd.to_numeric(numeric[column], errors="coerce").to_numpy(dtype="float64", na_value=np.nan)
        inf += int(np.isinf(values).sum())
        neg += int((values < 0).sum())
    report.infinity_count = inf
    report.negative_count = neg
    report.duplicate_rows = int(result.features.duplicated().sum())

    # id exclusion check
    if "id" in (result.feature_columns or []):
        report.errors.append("'id' is present in features and must be excluded.")

    if result.warnings:
        report.warnings.extend(result.warnings)
    if not report.loaded:
        report.errors.append("Dataset could not be loaded.")
    return report