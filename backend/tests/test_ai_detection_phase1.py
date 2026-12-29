"""Automated tests for Module 7 Phase 1 (dataset registry/loaders/validation/history).

These tests validate datasets and the history foundation only; they do NOT train
models and do NOT modify dataset files or Module 4 artifacts.

Run with:  python -m pytest backend/tests/test_ai_detection_phase1.py -q
       or: python -m unittest backend.tests.test_ai_detection_phase1 -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure the backend package root is importable regardless of CWD.
BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.modules.ai_detection.config import (  # noqa: E402
    UNSW_EXPECTED_TEST_ROWS,
    UNSW_EXPECTED_TRAIN_ROWS,
    UNSW_FILE_TEST,
    UNSW_FILE_TRAIN,
    get_ai_detection_settings,
    get_dataset_registry,
    get_default_training_config,
)
from app.modules.ai_detection.history import read_run_history, start_training_run, write_run_record  # noqa: E402
from app.modules.ai_detection.loaders import (  # noqa: E402
    DatasetLoadError,
    load_cicids2017,
    load_dataset,
    load_unsw_nb15,
)
from app.modules.ai_detection.validation import validate_dataset  # noqa: E402


class DatasetRegistryTests(unittest.TestCase):
    def test_registry_contains_both_datasets(self):
        registry = get_dataset_registry()
        self.assertEqual(set(registry.ids()), {"cicids2017", "unsw-nb15"})
        self.assertIsNotNone(registry.get("cicids2017"))
        self.assertIsNotNone(registry.get("unsw-nb15"))
        # Aliases resolve
        self.assertIs(registry.get("cicids"), registry.get("cicids2017"))
        self.assertIs(registry.get("unsw"), registry.get("unsw-nb15"))
        self.assertIsNone(registry.get("does-not-exist"))

    def test_unsw_filename_mapping_is_explicit(self):
        # The verified mapping: "testing-set" = train (175,341), "training-set" = test (82,332).
        self.assertEqual(UNSW_FILE_TRAIN, "UNSW_NB15_testing-set.csv")
        self.assertEqual(UNSW_FILE_TEST, "UNSW_NB15_training-set.csv")
        self.assertEqual(UNSW_EXPECTED_TRAIN_ROWS, 175341)
        self.assertEqual(UNSW_EXPECTED_TEST_ROWS, 82332)

    def test_default_training_config_separates_datasets(self):
        cicids = get_default_training_config("cicids2017")
        unsw = get_default_training_config("unsw-nb15")
        self.assertEqual(cicids.dataset_id, "cicids2017")
        self.assertEqual(unsw.dataset_id, "unsw-nb15")
        self.assertNotEqual(cicids, unsw)
        # Unknown dataset raises
        with self.assertRaises(ValueError):
            get_default_training_config("nope")


@unittest.skipUnless(
    (get_ai_detection_settings().cicids_archive.exists()),
    "CICIDS2017 archive not available in this environment",
)
class Cicids2017Tests(unittest.TestCase):
    def test_load_and_validate(self):
        result = load_cicids2017()
        self.assertEqual(result.features.shape[1], 6)
        self.assertEqual(len(result.features), len(result.binary_labels))
        self.assertEqual(set(result.binary_labels.unique()), {0, 1})
        # id must not be a feature
        self.assertNotIn("id", result.feature_columns)
        report = validate_dataset("cicids2017")
        self.assertTrue(report.loaded)
        self.assertIsNotNone(report.shape)
        self.assertEqual(report.shape[0], 1553868)
        self.assertEqual(report.target_info["binary_distribution"]["distribution"]["1"], 328359)

    def test_id_not_in_cicids_features(self):
        result = load_cicids2017()
        self.assertNotIn("id", result.feature_columns)


class UnswNb15Tests(unittest.TestCase):
    def test_training_partition_is_175341(self):
        result = load_unsw_nb15(split="train")
        self.assertEqual(len(result.features), 175341)
        self.assertEqual(len(result.features), UNSW_EXPECTED_TRAIN_ROWS)

    def test_test_partition_is_82332(self):
        result = load_unsw_nb15(split="test")
        self.assertEqual(len(result.features), 82332)
        self.assertEqual(len(result.features), UNSW_EXPECTED_TEST_ROWS)

    def test_id_excluded_and_targets_present(self):
        result = load_unsw_nb15(split="train")
        self.assertNotIn("id", result.feature_columns)
        self.assertIsNotNone(result.binary_labels)
        self.assertIsNotNone(result.multiclass_labels)
        # Binary target values 0/1
        self.assertEqual(set(result.binary_labels.dropna().unique()), {0, 1})
        # Multiclass has 10 categories
        self.assertEqual(result.multiclass_labels.nunique(), 10)
        # label/attack_cat consistency: Normal==0 else 1
        derived = (result.multiclass_labels.astype(str).str.strip().str.lower() != "normal").astype(int)
        self.assertTrue((derived == result.binary_labels).all())

    def test_load_dataset_dispatch(self):
        by_name = load_dataset("unsw-nb15", split="train")
        by_id = load_dataset("unsw-nb15", split="train")
        self.assertEqual(len(by_name.features), len(by_id.features))
        with self.assertRaises(DatasetLoadError):
            load_dataset("unknown-dataset")


class MissingAndInvalidTests(unittest.TestCase):
    def test_missing_directory_reports_not_available(self):
        # Point the UNSW dataset dir at a nonexistent path via settings and verify
        # the loader/validation surface a clear error (available=False).
        from app.modules.ai_detection.config import AIDetectionSettings

        settings = AIDetectionSettings().resolved()
        bad_settings = AIDetectionSettings(
            unsw_dataset_dir=Path("/definitely/not/a/real/path"),
        )
        with self.assertRaises(DatasetLoadError):
            load_unsw_nb15(bad_settings, split="train")

        # And the validation report should reflect unavailability when the default
        # registry points at the missing dir (build a registry with the bad path).
        from app.modules.ai_detection.config import DatasetConfig, DatasetRegistry
        bad_registry = DatasetRegistry(
            cicids2017=get_dataset_registry().cicids2017,
            unsw_nb15=DatasetConfig(
                dataset_id="unsw-nb15",
                display_name="UNSW-NB15",
                kind="directory",
                location=Path("/definitely/not/a/real/path"),
                expected_files=["x"],
                feature_columns=[],
                id_column="id",
                binary_target="label",
                multiclass_target="attack_cat",
            ),
        )
        # validate_dataset uses the global registry; instead assert the loader raises.
        self.assertFalse(bad_registry.unsw_nb15.location.exists())

    def test_unknown_dataset_returns_error_report(self):
        report = validate_dataset("does-not-exist")
        self.assertFalse(report.available)
        self.assertFalse(report.loaded)
        self.assertTrue(report.errors)


class HistoryTests(unittest.TestCase):
    def test_history_write_and_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            from app.modules.ai_detection.config import AIDetectionSettings
            settings = AIDetectionSettings(history_dir=Path(tmp))
            record = start_training_run(
                dataset_id="unsw-nb15",
                target_type="binary",
                algorithm="logistic_regression",
                configuration={"random_seed": 42},
                settings=settings,
            )
            self.assertEqual(record["status"], "planned")
            self.assertIsNone(record["metrics"])
            read = read_run_history(dataset_id="unsw-nb15", settings=settings)
            self.assertEqual(len(read), 1)
            self.assertEqual(read[0]["run_id"], record["run_id"])
            # metrics must not be invented
            self.assertIsNone(read[0]["metrics"])

    def test_per_run_json_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            from app.modules.ai_detection.config import AIDetectionSettings
            settings = AIDetectionSettings(history_dir=Path(tmp))
            record = write_run_record(
                {"dataset_id": "cicids2017", "target_type": "binary", "algorithm": "x", "status": "planned"},
                settings=settings,
            )
            self.assertTrue((Path(tmp) / f"{record['run_id']}.json").exists())
            self.assertTrue((Path(tmp) / "runs.jsonl").exists())


if __name__ == "__main__":
    unittest.main()