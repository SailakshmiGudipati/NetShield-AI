"""Training run history for Module 7 (Phase 1).

Filesystem-based JSONL history stored OUTSIDE the Git repository under:
    <LOCALAPPDATA>/NetShieldAI/AIDetection/training_history/runs.jsonl

Each record stores: run_id, dataset, target_type, algorithm, timestamp,
configuration, status, and metrics (only when available - never invented).
Phase 1 does not train; this module only provides the write/read foundation.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import HISTORY_DIR, AIDetectionSettings, get_ai_detection_settings


def create_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]


def _history_dir(settings: AIDetectionSettings | None = None) -> Path:
    settings = settings or get_ai_detection_settings()
    return Path(settings.history_dir)


def _record_path(run_id: str, settings: AIDetectionSettings | None = None) -> Path:
    return _history_dir(settings) / f"{run_id}.json"


def write_run_record(
    record: dict[str, Any],
    *,
    settings: AIDetectionSettings | None = None,
) -> dict[str, Any]:
    """Persist a run record as both a JSON file and an append-only JSONL line."""
    settings = settings or get_ai_detection_settings()
    directory = _history_dir(settings)
    directory.mkdir(parents=True, exist_ok=True)
    run_id = record.get("run_id") or create_run_id()
    full = {
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": record.get("status", "planned"),
        **{k: v for k, v in record.items() if k not in {"run_id", "created_at", "status"}},
    }
    # Write per-run JSON (atomic-ish).
    temp = _record_path(run_id, settings).with_suffix(".json.tmp")
    temp.write_text(json.dumps(full, indent=2, default=str), encoding="utf-8")
    temp.replace(_record_path(run_id, settings))
    # Append to the JSONL index. Upsert by run_id: if a record with this run_id
    # already exists, replace that line so history stays one-entry-per-run and
    # earlier entries are never duplicated or corrupted.
    jsonl_path = directory / "runs.jsonl"
    lines: list[str] = []
    if jsonl_path.exists():
        with jsonl_path.open("r", encoding="utf-8") as fh:
            lines = fh.readlines()
    updated = False
    new_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            existing = json.loads(stripped)
        except json.JSONDecodeError:
            new_lines.append(line)  # preserve malformed lines verbatim
            continue
        if existing.get("run_id") == run_id:
            new_lines.append(json.dumps(full, default=str) + "\n")
            updated = True
        else:
            new_lines.append(line)
    if not updated:
        new_lines.append(json.dumps(full, default=str) + "\n")
    with jsonl_path.open("w", encoding="utf-8") as fh:
        fh.writelines(new_lines)
    return full


def read_run_history(
    *,
    dataset_id: str | None = None,
    settings: AIDetectionSettings | None = None,
) -> list[dict[str, Any]]:
    """Read all run records (optionally filtered by dataset_id) from JSONL."""
    settings = settings or get_ai_detection_settings()
    jsonl = _history_dir(settings) / "runs.jsonl"
    if not jsonl.exists():
        return []
    records: list[dict[str, Any]] = []
    with jsonl.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if dataset_id is None or record.get("dataset_id") == dataset_id:
                records.append(record)
    return records


def read_run(run_id: str, *, settings: AIDetectionSettings | None = None) -> dict[str, Any] | None:
    settings = settings or get_ai_detection_settings()
    path = _record_path(run_id, settings)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def start_training_run(
    *,
    dataset_id: str,
    target_type: str,
    algorithm: str,
    configuration: dict[str, Any] | None = None,
    settings: AIDetectionSettings | None = None,
) -> dict[str, Any]:
    """Create a 'planned' run record. Phase 1 does not train; this records intent."""
    record = {
        "run_id": create_run_id(),
        "dataset_id": dataset_id,
        "target_type": target_type,
        "algorithm": algorithm,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "configuration": configuration or {},
        "status": "planned",
        "metrics": None,
    }
    return write_run_record(record, settings=settings)


class TrainingRunHistory:
    """Thin facade over the JSONL/JSON history for callers (e.g. future APIs)."""

    def __init__(self, settings: AIDetectionSettings | None = None):
        self._settings = settings or get_ai_detection_settings()

    def start(self, **kwargs) -> dict[str, Any]:
        return start_training_run(settings=self._settings, **kwargs)

    def all(self, dataset_id: str | None = None) -> list[dict[str, Any]]:
        return read_run_history(dataset_id=dataset_id, settings=self._settings)

    def get(self, run_id: str) -> dict[str, Any] | None:
        return read_run(run_id, settings=self._settings)