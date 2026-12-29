"""CLI entry point for Module 7 (Phase 1 validation + Phase 2 training/comparison).

Examples (PowerShell):
  python -m app.modules.ai_detection.cli --dataset both
  python -m app.modules.ai_detection.cli --dataset unsw-nb15 --task binary --algorithms logistic_regression,random_forest
  python -m app.modules.ai_detection.cli --dataset unsw-nb15 --task multiclass --algorithms random_forest,gradient_boosting
  python -m app.modules.ai_detection.cli --dataset cicids2017 --task binary
  python -m app.modules.ai_detection.cli --list-runs
  python -m app.modules.ai_detection.cli --run <run_id>

This module trains and benchmarks algorithms (Phase 2). It does NOT enable live
prediction or operational detection, and does NOT modify Module 4 artifacts.
"""

from __future__ import annotations

import argparse
import json
import sys


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai_detection",
        description=(
            "Module 7 AI Detection. Phase 1: --dataset validation only. "
            "Phase 2: --train/--task runs algorithm training + comparison. "
            "Do not connect these models to live traffic."
        ),
        epilog=(
            "Examples:\n"
            "  python -m app.modules.ai_detection.cli --dataset both\n"
            "  python -m app.modules.ai_detection.cli --dataset unsw-nb15 --task binary "
            "--algorithms logistic_regression,knn --knn-max-rows 20000\n"
            "  python -m app.modules.ai_detection.cli --dataset unsw-nb15 --task multiclass\n"
            "  python -m app.modules.ai_detection.cli --dataset cicids2017 --task binary\n"
            "  python -m app.modules.ai_detection.cli --list-runs\n"
            "  python -m app.modules.ai_detection.cli --run <run_id>\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--dataset",
        choices=["cicids2017", "unsw-nb15", "both"],
        default=None,
        help="Dataset to validate (with --validate-only) or train (with --train).",
    )
    parser.add_argument(
        "--split",
        choices=["full", "train", "test"],
        default="full",
        help="UNSW split for validation (default: full = training partition).",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Only validate datasets (Phase 1 behavior) and exit.",
    )
    parser.add_argument(
        "--train",
        action="store_true",
        help="Train and benchmark (Phase 2). Requires --dataset and --task.",
    )
    parser.add_argument(
        "--task",
        choices=["binary", "multiclass"],
        default=None,
        help="Task for training (multiclass only for unsw-nb15).",
    )
    parser.add_argument(
        "--algorithms",
        default=None,
        help="Comma-separated algorithm keys (default: all supported).",
    )
    parser.add_argument("--knn-max-rows", type=int, default=20000, help="Subsample fit rows for KNN (cost control).")
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    parser.add_argument("--list-runs", action="store_true", help="List training-run history.")
    parser.add_argument("--run", default=None, help="Show a specific training run by run_id.")
    return parser


def _run_validation(args) -> int:
    from .validation import validate_dataset

    targets = ["cicids2017", "unsw-nb15"] if args.dataset == "both" else [args.dataset]
    any_error = False
    for dataset_id in targets:
        report = validate_dataset(dataset_id, split=args.split)
        print("=" * 78)
        print(report.to_text())
        print("=" * 78)
        if not report.loaded:
            any_error = True
    return 1 if any_error else 0


def _run_training(args) -> int:
    from .history import read_run_history
    from .training import train_dataset_task

    if not args.task:
        print("ERROR: --train requires --task binary|multiclass", file=sys.stderr)
        return 2
    if args.dataset == "both":
        print("ERROR: train one dataset/task at a time; use --dataset cicids2017|unsw-nb15.", file=sys.stderr)
        return 2
    if args.dataset == "cicids2017" and args.task == "multiclass":
        print("ERROR: CICIDS2017 Phase 2 supports binary only.", file=sys.stderr)
        return 2

    algorithms = None
    if args.algorithms:
        algorithms = [a.strip() for a in args.algorithms.split(",") if a.strip()]

    print(f"Training dataset={args.dataset} task={args.task} algorithms={algorithms or 'all'}")
    result = train_dataset_task(
        dataset_id=args.dataset,
        task=args.task,
        algorithms=algorithms,
        random_seed=args.seed,
        knn_max_rows=args.knn_max_rows,
        progress=lambda run_id, message: print(f"  [{run_id}] {message}"),
    )
    print("\n" + "=" * 78)
    print(json.dumps(result, indent=2, default=str))
    print("=" * 78)
    return 0 if result.get("status") == "completed" else 1


def _run_history(args) -> int:
    from .history import read_run, read_run_history

    if args.run:
        record = read_run(args.run)
        if record is None:
            print(f"Run not found: {args.run}", file=sys.stderr)
            return 1
        print(json.dumps(record, indent=2, default=str))
        return 0
    records = read_run_history()
    if not records:
        print("No training runs recorded yet.")
        return 0
    print(f"{'run_id':40} {'dataset':14} {'task':10} {'algorithms':40} status")
    for r in records:
        print(f"{r.get('run_id',''):40} {str(r.get('dataset_id','')):14} {str(r.get('target_type','')):10} {str(r.get('algorithm','')):40} {r.get('status','')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.list_runs:
        return _run_history(args)
    if args.run:
        return _run_history(args)

    if args.train:
        return _run_training(args)

    # Default: validation (Phase 1 behavior preserved).
    if args.dataset is None:
        args.dataset = "both"
    return _run_validation(args)


if __name__ == "__main__":
    sys.exit(main())