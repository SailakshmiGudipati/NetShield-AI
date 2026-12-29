"""Standalone migration CLI.

Usage (from the backend directory):
    python scripts/migrate.py status
    python scripts/migrate.py apply --expect-database <database-name>
    python scripts/migrate.py verify
    python scripts/migrate.py baseline <version> --expect-database <database-name>

Migrations are applied manually with this command only. The application
never runs migrations automatically at startup; startup merely verifies
that every migration is recorded with a matching checksum.

Schema-changing commands (apply, baseline) require --expect-database and
refuse to connect unless it exactly matches the resolved DATABASE_NAME.
"""

import argparse
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app import migration_runner
from app.config import settings
from app.database import close_pool, get_connection, init_pool, put_connection


def _assert_expected_database(expected) -> bool:
    """Safety guard for schema-changing commands. Compares only database
    names; never prints credentials or connection details."""
    resolved = settings.DATABASE_NAME
    if not expected:
        print(
            "ERROR: refusing to run: --expect-database is required for "
            "apply/baseline. No connection was made.",
            file=sys.stderr,
        )
        return False
    if expected != resolved:
        print(
            f"ERROR: refusing to run: --expect-database '{expected}' does "
            f"not match resolved DATABASE_NAME '{resolved}'. "
            "No connection was made.",
            file=sys.stderr,
        )
        return False
    return True


def _print_status(conn):
    try:
        statuses = migration_runner.migration_status(conn)
    except migration_runner.SchemaMigrationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    applied_count = 0
    first_pending = None
    for status in statuses:
        if status.applied:
            applied_count += 1
            print(
                f"[applied] {status.version}  {status.filename}  "
                f"checksum={'ok' if status.checksum_ok else 'MISMATCH'}"
            )
        else:
            if first_pending is None:
                first_pending = status
            print(f"[pending] {status.version}  {status.filename}")
    print(
        f"{applied_count}/{len(statuses)} migration(s) applied"
        + (
            f"; first pending: {first_pending.version} ({first_pending.filename})"
            if first_pending
            else "; schema is up to date"
        )
    )
    return 0


def _cmd_status(conn):
    return _print_status(conn)


def _cmd_verify(conn):
    try:
        migration_runner.verify_schema(conn)
    except migration_runner.SchemaMigrationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print("Schema verification passed: all migrations applied, checksums match.")
    return 0


def _cmd_apply(conn, expect_database=None):
    if not _assert_expected_database(expect_database):
        return 1
    try:
        applied = migration_runner.apply_pending(conn)
    except migration_runner.SchemaMigrationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if applied:
        print(f"Applied migration(s): {', '.join(applied)}")
    else:
        print("No pending migrations; schema already up to date.")
    return 0


def _cmd_baseline(conn, version, expect_database=None):
    if not _assert_expected_database(expect_database):
        return 1
    print(
        "Baseline adoption: historical migrations will NOT be executed. "
        "Required schema objects for the claimed version are verified, "
        "and tracking rows are recorded using the checksums of the "
        "migration files as they exist now. A baseline checksum identifies "
        "the current migration file; it cannot by itself prove the exact "
        "historical SQL that originally created this database's schema."
    )
    try:
        recorded = migration_runner.baseline(conn, version)
    except migration_runner.SchemaMigrationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(
        f"Baselined database at version {version}; recorded migration(s): "
        f"{', '.join(recorded)}"
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "NetShield AI migration runner. Migrations are never applied "
            "automatically; use this command explicitly."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "status", help="Show applied and pending migrations."
    )
    apply_parser = subparsers.add_parser(
        "apply", help="Apply pending migrations in order, stopping on "
        "the first failure."
    )
    apply_parser.add_argument(
        "--expect-database",
        required=True,
        help="Must exactly match the resolved DATABASE_NAME or the "
        "command aborts before connecting (e.g. netshield_migration_test "
        "for a disposable test database).",
    )
    subparsers.add_parser(
        "verify",
        help="Verify every migration is recorded and checksums match.",
    )
    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Adopt an existing database at <version> after verifying its "
        "schema (does not execute historical migrations).",
    )
    baseline_parser.add_argument(
        "version",
        help="Migration version to baseline at, e.g. 008 "
        "(see 'status' for versions).",
    )
    baseline_parser.add_argument(
        "--expect-database",
        required=True,
        help="Must exactly match the resolved DATABASE_NAME or the "
        "command aborts before connecting.",
    )
    args = parser.parse_args(argv)

    # Guard runs before init_pool()/get_connection(): a mismatch must not
    # open a PostgreSQL connection at all.
    if args.command in ("apply", "baseline"):
        if not _assert_expected_database(args.expect_database):
            return 1

    init_pool()
    conn = get_connection()
    try:
        if args.command == "status":
            return _cmd_status(conn)
        if args.command == "apply":
            return _cmd_apply(conn, args.expect_database)
        if args.command == "verify":
            return _cmd_verify(conn)
        if args.command == "baseline":
            return _cmd_baseline(conn, args.version, args.expect_database)
        return 2  # pragma: no cover - argparse enforces choices
    finally:
        try:
            conn.rollback()
        except Exception:
            pass
        put_connection(conn)
        close_pool()


if __name__ == "__main__":
    raise SystemExit(main())
