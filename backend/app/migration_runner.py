"""Migration discovery, checksum tracking, verification, application and
baseline adoption for the numbered SQL migrations in ``backend/migrations``.

Transaction model: every migration file is wrapped in an explicit
``BEGIN;`` … ``COMMIT;`` pair. To keep each migration and its
``schema_migrations`` tracking row atomic, the runner verifies that a file
contains exactly that one wrapper (and no other transaction control) and
removes only those two standalone lines before executing the file inside a
single psycopg2 transaction together with the tracking INSERT. No other
rewriting of migration SQL is performed; a file that does not follow the
expected wrapper shape is refused rather than guessed at.
"""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"

# Stable key serializing concurrent migration runners per migration
# transaction. Arbitrary but fixed; must not collide with other advisory
# locks (the Module 5 evaluator uses 5013705001).
ADVISORY_LOCK_KEY = 729384756

TRACKING_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS public.schema_migrations (
    version    VARCHAR(20) PRIMARY KEY,
    filename   VARCHAR(255) NOT NULL,
    checksum   CHAR(64) NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
"""

_FILENAME_RE = re.compile(r"^(\d+)([a-z]?)_(.+)\.sql$")


class SchemaMigrationError(RuntimeError):
    """Raised when migration state is missing, inconsistent, or unsafe."""


@dataclass(frozen=True)
class MigrationFile:
    version: str
    suffix: str
    number: int
    filename: str
    path: Path
    checksum: str

    def sort_key(self):
        return (self.number, self.suffix, self.filename)


@dataclass(frozen=True)
class MigrationStatus:
    version: str
    filename: str
    applied: bool
    checksum_ok: bool | None
    recorded_checksum: str | None
    current_checksum: str


def checksum_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def checksum_file(path) -> str:
    return checksum_bytes(Path(path).read_bytes())


def parse_migration_filename(filename: str):
    match = _FILENAME_RE.match(filename)
    if not match:
        return None
    digits, suffix, _name = match.groups()
    return digits + suffix, int(digits), suffix


def discover_migrations(migrations_dir=None):
    """All migration files in deterministic execution order.

    Order is numeric prefix, then alphabetic suffix (so ``001b`` sorts
    after ``001`` and before ``002``), then filename. A ``.sql`` file that
    does not follow the naming convention, or a duplicated version, is an
    error rather than something to silently skip.
    """
    directory = Path(migrations_dir) if migrations_dir else MIGRATIONS_DIR
    migrations = []
    seen_versions = {}
    for path in sorted(directory.glob("*.sql"), key=lambda p: p.name):
        parsed = parse_migration_filename(path.name)
        if parsed is None:
            raise SchemaMigrationError(
                f"Migration file {path.name} does not follow the "
                "<version>_<name>.sql naming convention; refusing to guess "
                "its execution order."
            )
        version, number, suffix = parsed
        if version in seen_versions:
            raise SchemaMigrationError(
                f"Duplicate migration version {version}: "
                f"{seen_versions[version]} and {path.name}."
            )
        seen_versions[version] = path.name
        migrations.append(
            MigrationFile(
                version=version,
                suffix=suffix,
                number=number,
                filename=path.name,
                path=path,
                checksum=checksum_file(path),
            )
        )
    migrations.sort(key=lambda m: m.sort_key())
    return migrations


def strip_transaction_wrapper(sql: str, filename: str = "<migration>") -> str:
    """Remove the single standalone BEGIN;/COMMIT; wrapper from a file.

    Fails closed: anything other than exactly one ``BEGIN;`` line before
    exactly one ``COMMIT;`` line, or any standalone ``ROLLBACK;`` /
    ``START TRANSACTION;``, is refused. ``END;`` lines belonging to
    plpgsql bodies are untouched.
    """
    lines = sql.splitlines()
    begins = [i for i, line in enumerate(lines) if line.strip() == "BEGIN;"]
    commits = [i for i, line in enumerate(lines) if line.strip() == "COMMIT;"]
    forbidden = [
        i
        for i, line in enumerate(lines)
        if line.strip() in ("ROLLBACK;", "START TRANSACTION;")
    ]
    if len(begins) != 1 or len(commits) != 1 or begins[0] > commits[0] or forbidden:
        raise SchemaMigrationError(
            f"Migration {filename} does not have exactly one standalone "
            "BEGIN;/COMMIT; wrapper (and no other transaction control); "
            "refusing to execute it without its wrapper."
        )
    kept = [
        line
        for i, line in enumerate(lines)
        if i not in (begins[0], commits[0])
    ]
    return "\n".join(kept) + "\n"


def _tracking_table_exists(cur) -> bool:
    cur.execute("SELECT to_regclass('public.schema_migrations') AS regclass")
    row = cur.fetchone()
    return bool(row and row["regclass"] is not None)


def _get_applied(cur):
    """Recorded migrations as {version: row}; {} if table absent."""
    if not _tracking_table_exists(cur):
        return None
    cur.execute(
        "SELECT version, filename, checksum FROM public.schema_migrations"
    )
    applied = {}
    for row in cur.fetchall() or []:
        applied[row["version"]] = {
            "filename": row["filename"],
            "checksum": row["checksum"],
        }
    return applied


def ensure_tracking_table(conn) -> None:
    """Create the tracking table if absent, serialized by the advisory
    lock. ``CREATE TABLE IF NOT EXISTS`` alone is not concurrency-safe:
    two processes creating ``schema_migrations`` simultaneously can race
    in the catalog (``pg_type_typname_nsp_index`` unique violation).
    Acquiring ``pg_advisory_xact_lock`` first makes the second creator
    wait until the first commits, then observe the existing table. The
    transaction-level lock is released by the commit below; no
    session-level lock is taken."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT pg_advisory_xact_lock(%s)", (ADVISORY_LOCK_KEY,)
        )
        cur.execute(TRACKING_TABLE_DDL)
    conn.commit()


def _validate_applied(migrations, applied):
    """Cross-check recorded rows against the files on disk.

    Raises SchemaMigrationError for unknown recorded versions, missing
    files, checksum mismatches, and out-of-order (non-prefix) application.
    Returns the first missing MigrationFile, or None when all applied.
    """
    by_version = {m.version: m for m in migrations}
    for version in sorted(applied, key=lambda v: (int(v.rstrip("abcdefghijklmnopqrstuvwxyz")) if v.rstrip("abcdefghijklmnopqrstuvwxyz").isdigit() else 10**9, v)):
        recorded = applied[version]
        migration = by_version.get(version)
        if migration is None:
            raise SchemaMigrationError(
                f"Recorded migration {version} ({recorded['filename']}) has "
                "no corresponding migration file in backend/migrations; "
                "refusing to continue with a missing migration file."
            )
        if recorded["checksum"] != migration.checksum:
            raise SchemaMigrationError(
                f"Checksum mismatch for migration {version} "
                f"({migration.filename}): database recorded "
                f"{recorded['checksum']}, current file hashes to "
                f"{migration.checksum}. The migration file was modified "
                "after being applied; restore the applied content or "
                "investigate before proceeding."
            )
    first_missing = None
    for migration in migrations:
        if migration.version not in applied:
            first_missing = migration
            break
        first_missing = None
    if first_missing is not None:
        later_applied = [
            m.version
            for m in migrations
            if m.version in applied
            and m.sort_key() > first_missing.sort_key()
        ]
        if later_applied:
            raise SchemaMigrationError(
                f"Migrations are applied out of order: "
                f"{first_missing.version} ({first_missing.filename}) is "
                f"not applied but later migration(s) "
                f"{', '.join(later_applied)} are recorded. Refusing to "
                "apply migrations out of order."
            )
    return first_missing


def build_status(migrations, applied):
    statuses = []
    for migration in migrations:
        recorded = applied.get(migration.version) if applied else None
        statuses.append(
            MigrationStatus(
                version=migration.version,
                filename=migration.filename,
                applied=recorded is not None,
                checksum_ok=(
                    None
                    if recorded is None
                    else recorded["checksum"] == migration.checksum
                ),
                recorded_checksum=recorded["checksum"] if recorded else None,
                current_checksum=migration.checksum,
            )
        )
    return statuses


def verify_schema(conn, migrations=None) -> list:
    """Read-only check that every migration is recorded with a matching
    checksum. Raises SchemaMigrationError with an actionable message."""
    migrations = migrations if migrations is not None else discover_migrations()
    with conn.cursor() as cur:
        applied = _get_applied(cur)
        if applied is None:
            raise SchemaMigrationError(
                "Migration tracking table public.schema_migrations does not "
                "exist. Run 'python scripts/migrate.py apply "
                "--expect-database <database-name>' for a fresh "
                "database, or 'python scripts/migrate.py baseline "
                "<version> --expect-database <database-name>' "
                "to adopt an existing database (see docs)."
            )
        first_missing = _validate_applied(migrations, applied)
        if first_missing is not None:
            raise SchemaMigrationError(
                f"Required migration {first_missing.version} "
                f"({first_missing.filename}) is not applied. Run "
                "'python scripts/migrate.py apply --expect-database "
                "<database-name>' to apply pending "
                "migrations in order."
            )
        failures = verify_structure(cur)
    if failures:
        raise _drift_error(failures)
    return build_status(migrations, applied)


def migration_status(conn, migrations=None) -> list:
    """Status per migration file; never raises for missing/pending state,
    but does raise for recorded rows that cannot be reconciled with files
    on disk (unknown version, missing file, checksum mismatch)."""
    migrations = migrations if migrations is not None else discover_migrations()
    with conn.cursor() as cur:
        applied = _get_applied(cur)
    if applied is None:
        applied = {}
    # Surface checksum/unknown/out-of-order problems except plain pending.
    by_version = {m.version: m for m in migrations}
    for version, recorded in applied.items():
        migration = by_version.get(version)
        if migration is None:
            raise SchemaMigrationError(
                f"Recorded migration {version} ({recorded['filename']}) has "
                "no corresponding migration file in backend/migrations."
            )
        if recorded["checksum"] != migration.checksum:
            raise SchemaMigrationError(
                f"Checksum mismatch for migration {version} "
                f"({migration.filename})."
            )
    return build_status(migrations, applied)


def apply_pending(conn, migrations=None) -> list:
    """Apply pending migrations in order, each atomically with its
    tracking row. Stops at the first failure (that migration's transaction
    is rolled back). Returns versions applied during this call."""
    migrations = migrations if migrations is not None else discover_migrations()
    ensure_tracking_table(conn)
    # Refuse to apply anything when previously applied migrations have
    # structural drift (checked only up to the latest applied version,
    # since later objects legitimately do not exist yet).
    try:
        with conn.cursor() as cur:
            applied = _get_applied(cur) or {}
            if applied:
                _validate_applied(migrations, applied)
                latest = max(applied, key=version_key)
                failures = verify_structure(cur, upto_version=latest)
                if failures:
                    raise _drift_error(failures)
        conn.commit()
    except SchemaMigrationError:
        conn.rollback()
        raise
    applied_now = []
    for migration in migrations:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT pg_advisory_xact_lock(%s)", (ADVISORY_LOCK_KEY,)
                )
                applied = _get_applied(cur)
            _validate_applied(migrations, applied)
            if migration.version in applied:
                conn.commit()
                continue
            # Pending migration must be the first missing one: _validate
            # already rejects recorded-later/pending-earlier, and any
            # earlier pending file would be earlier in this loop.
            sql = strip_transaction_wrapper(
                migration.path.read_text(encoding="utf-8"), migration.filename
            )
            with conn.cursor() as cur:
                cur.execute(sql)
                cur.execute(
                    "INSERT INTO public.schema_migrations "
                    "(version, filename, checksum) VALUES (%s, %s, %s)",
                    (migration.version, migration.filename, migration.checksum),
                )
            conn.commit()
            applied_now.append(migration.version)
        except SchemaMigrationError:
            conn.rollback()
            raise
        except Exception as exc:
            conn.rollback()
            raise SchemaMigrationError(
                f"Migration {migration.version} ({migration.filename}) "
                f"failed and was rolled back; no tracking row was recorded "
                f"for it. Fix the cause and rerun "
                f"'python scripts/migrate.py apply --expect-database "
                f"<database-name>'. Error: {exc}"
            ) from exc
    return applied_now


def version_key(version: str):
    match = re.match(r"^(\d+)([a-z]*)$", version)
    if not match:
        return (10**9, version)
    return (int(match.group(1)), match.group(2))


# --- Structural drift detection ------------------------------------------------
# Expected final structure per migration, compared read-only against
# pg_catalog metadata (format_type, pg_constraint definitions, pg_indexes).
# Column entries are (version_introduced, table, column, type, not_null);
# a later entry for the same column overrides type/nullability from that
# version onwards (009 relaxes prediction_alerts.priority, 011 relaxes
# notification_outbox.alert_id). CHECK constraint definitions are NOT
# compared (documented limitation); PK/FK/unique/indexes/types/nullability/
# seed rows are.

_T = "timestamp with time zone"
EXPECTED_COLUMNS = [
    ("001", "roles", "id", "bigint", True),
    ("001", "roles", "role_name", "character varying(50)", True),
    ("001", "roles", "description", "text", False),
    ("001", "permissions", "id", "bigint", True),
    ("001", "permissions", "permission_code", "character varying(100)", True),
    ("001", "permissions", "module", "character varying(50)", True),
    ("001", "permissions", "description", "text", False),
    ("001", "role_permissions", "role_id", "bigint", True),
    ("001", "role_permissions", "permission_id", "bigint", True),
    ("001", "users", "id", "bigint", True),
    ("001", "users", "username", "character varying(50)", True),
    ("001", "users", "email", "character varying(255)", True),
    ("001", "users", "full_name", "character varying(150)", True),
    ("001", "users", "password_hash", "character varying(255)", True),
    ("001", "users", "status", "character varying(20)", True),
    ("001", "users", "created_at", _T, True),
    ("001", "users", "updated_at", _T, True),
    ("006", "users", "clearance_level", "character varying(20)", True),
    ("006", "users", "clearance_is_custom", "boolean", True),
    ("001", "user_roles", "user_id", "bigint", True),
    ("001", "user_roles", "role_id", "bigint", True),
    ("001", "user_roles", "assigned_at", _T, True),
    ("001", "teams", "id", "bigint", True),
    ("001", "teams", "team_name", "character varying(100)", True),
    ("001", "teams", "description", "text", False),
    ("001", "teams", "lead_user_id", "bigint", False),
    ("001", "teams", "created_at", _T, True),
    ("001", "teams", "updated_at", _T, True),
    ("001", "team_members", "team_id", "bigint", True),
    ("001", "team_members", "user_id", "bigint", True),
    ("001", "team_members", "assigned_at", _T, True),
    ("001", "audit_logs", "id", "bigint", True),
    ("001", "audit_logs", "actor_user_id", "bigint", False),
    ("001", "audit_logs", "action", "character varying(100)", True),
    ("001", "audit_logs", "target_type", "character varying(50)", False),
    ("001", "audit_logs", "target_id", "character varying(100)", False),
    ("001", "audit_logs", "status", "character varying(20)", True),
    ("001", "audit_logs", "details", "jsonb", False),
    ("001", "audit_logs", "ip_address", "character varying(45)", False),
    ("001", "audit_logs", "timestamp", _T, True),
    ("001", "refresh_tokens", "id", "bigint", True),
    ("001", "refresh_tokens", "user_id", "bigint", True),
    ("001", "refresh_tokens", "token_hash", "character varying(64)", True),
    ("001", "refresh_tokens", "expires_at", _T, True),
    ("001", "refresh_tokens", "revoked", "boolean", True),
    ("001", "refresh_tokens", "created_at", _T, True),
    ("001b", "network_packets", "id", "bigint", True),
    ("001b", "network_packets", "packet_timestamp", _T, False),
    ("001b", "network_packets", "source_ip", "character varying(45)", False),
    ("001b", "network_packets", "destination_ip", "character varying(45)", False),
    ("001b", "network_packets", "source_port", "integer", False),
    ("001b", "network_packets", "destination_port", "integer", False),
    ("001b", "network_packets", "protocol", "character varying(50)", False),
    ("001b", "network_packets", "packet_size", "integer", False),
    ("002", "network_packets", "capture_id", "character varying(100)", False),
    ("002", "network_packets", "frame_number", "bigint", False),
    ("002", "network_packets", "protocol_confirmed", "boolean", False),
    ("002", "network_packets", "protocol_confidence", "character varying(20)", False),
    ("002", "network_packets", "traffic_direction", "character varying(20)", True),
    ("002", "network_packets", "import_key", "character varying(64)", False),
    ("004", "network_packets", "capture_source", "character varying(20)", True),
    ("004", "network_capture_sessions", "id", "character varying(64)", True),
    ("004", "network_capture_sessions", "interface_id", "character varying(255)", True),
    ("004", "network_capture_sessions", "interface_name", "character varying(255)", False),
    ("004", "network_capture_sessions", "started_by_user_id", "bigint", False),
    ("004", "network_capture_sessions", "status", "character varying(20)", True),
    ("004", "network_capture_sessions", "started_at", _T, True),
    ("004", "network_capture_sessions", "stopped_at", _T, False),
    ("004", "network_capture_sessions", "packets_received", "bigint", True),
    ("004", "network_capture_sessions", "packets_inserted", "bigint", True),
    ("004", "network_capture_sessions", "packets_dropped", "bigint", True),
    ("004", "network_capture_sessions", "error_message", "text", False),
    ("005", "network_alerts", "id", "bigint", True),
    ("005", "network_alerts", "rule_name", "character varying(100)", True),
    ("005", "network_alerts", "severity", "character varying(20)", True),
    ("005", "network_alerts", "status", "character varying(20)", True),
    ("005", "network_alerts", "source_ip", "character varying(45)", False),
    ("005", "network_alerts", "destination_ip", "character varying(45)", False),
    ("005", "network_alerts", "capture_source", "character varying(20)", True),
    ("005", "network_alerts", "capture_id", "character varying(100)", False),
    ("005", "network_alerts", "observed_count", "bigint", True),
    ("005", "network_alerts", "threshold_value", "bigint", True),
    ("005", "network_alerts", "window_seconds", "integer", True),
    ("005", "network_alerts", "explanation", "text", True),
    ("005", "network_alerts", "detected_at", _T, True),
    ("005", "network_alerts", "dedupe_key", "character varying(255)", True),
    ("005", "network_alerts", "acknowledged_at", _T, False),
    ("005", "network_alerts", "acknowledged_by", "bigint", False),
    ("005", "network_alerts", "resolved_at", _T, False),
    ("005", "network_alerts", "resolved_by", "bigint", False),
    ("005", "network_alerts", "created_at", _T, True),
    ("005", "network_alerts", "updated_at", _T, True),
    ("006", "security_clearance_levels", "clearance_level", "character varying(20)", True),
    ("006", "security_clearance_levels", "level_order", "smallint", True),
    ("006", "security_resource_classifications", "resource_key", "character varying(120)", True),
    ("006", "security_resource_classifications", "classification", "character varying(20)", True),
    ("006", "security_resource_classifications", "description", "text", True),
    ("006", "security_resource_classifications", "updated_by", "bigint", False),
    ("006", "security_resource_classifications", "updated_at", _T, True),
    ("007", "suspicious_activity_reports", "id", "bigint", True),
    ("007", "suspicious_activity_reports", "title", "character varying(200)", True),
    ("007", "suspicious_activity_reports", "description", "text", True),
    ("007", "suspicious_activity_reports", "source_ip", "character varying(45)", False),
    ("007", "suspicious_activity_reports", "destination_ip", "character varying(45)", False),
    ("007", "suspicious_activity_reports", "related_anomaly_id", "character varying(160)", False),
    ("007", "suspicious_activity_reports", "related_alert_id", "bigint", False),
    ("007", "suspicious_activity_reports", "severity", "character varying(20)", True),
    ("007", "suspicious_activity_reports", "reported_by", "bigint", False),
    ("007", "suspicious_activity_reports", "reporter_username", "character varying(50)", True),
    ("007", "suspicious_activity_reports", "reporter_full_name", "character varying(150)", True),
    ("007", "suspicious_activity_reports", "team_id", "bigint", False),
    ("007", "suspicious_activity_reports", "team_name", "character varying(100)", True),
    ("007", "suspicious_activity_reports", "status", "character varying(30)", True),
    ("007", "suspicious_activity_reports", "reported_at", _T, True),
    ("007", "suspicious_activity_reports", "updated_at", _T, True),
    ("007", "suspicious_activity_report_decisions", "id", "bigint", True),
    ("007", "suspicious_activity_report_decisions", "report_id", "bigint", True),
    ("007", "suspicious_activity_report_decisions", "team_id", "bigint", False),
    ("007", "suspicious_activity_report_decisions", "team_name", "character varying(100)", True),
    ("007", "suspicious_activity_report_decisions", "reviewer_user_id", "bigint", False),
    ("007", "suspicious_activity_report_decisions", "reviewer_username", "character varying(50)", True),
    ("007", "suspicious_activity_report_decisions", "reviewer_full_name", "character varying(150)", True),
    ("007", "suspicious_activity_report_decisions", "decision", "character varying(20)", True),
    ("007", "suspicious_activity_report_decisions", "decision_note", "text", False),
    ("007", "suspicious_activity_report_decisions", "decided_at", _T, True),
    ("008", "prediction_alerts", "id", "bigint", True),
    ("008", "prediction_alerts", "capture_id", "character varying(64)", True),
    ("008", "prediction_alerts", "flow_id", "character varying(64)", True),
    ("008", "prediction_alerts", "model_version", "character varying(160)", True),
    ("008", "prediction_alerts", "capture_source", "character varying(20)", True),
    ("008", "prediction_alerts", "source_ip", "character varying(45)", False),
    ("008", "prediction_alerts", "destination_ip", "character varying(45)", False),
    ("008", "prediction_alerts", "source_port", "integer", False),
    ("008", "prediction_alerts", "destination_port", "integer", False),
    ("008", "prediction_alerts", "protocol", "integer", False),
    ("008", "prediction_alerts", "attack_probability", "double precision", True),
    ("008", "prediction_alerts", "risk_score", "numeric(4,2)", True),
    ("008", "prediction_alerts", "predicted_class", "character varying(10)", True),
    ("008", "prediction_alerts", "priority", "character varying(10)", True),
    ("009", "prediction_alerts", "priority", "character varying(10)", False),
    ("008", "prediction_alerts", "priority_reason", "text", True),
    ("008", "prediction_alerts", "threshold_policy_version", "character varying(160)", True),
    ("008", "prediction_alerts", "detected_at", _T, True),
    ("008", "prediction_alerts", "created_at", _T, True),
    ("009", "prediction_alerts", "prediction_rationale", "text", True),
    ("009", "prediction_alerts", "prioritization_status", "character varying(40)", True),
    ("009", "prediction_alerts", "alert_mode", "character varying(20)", True),
    ("008", "incidents", "id", "bigint", True),
    ("008", "incidents", "alert_id", "bigint", True),
    ("008", "incidents", "status", "character varying(20)", True),
    ("008", "incidents", "created_at", _T, True),
    ("008", "incidents", "updated_at", _T, True),
    ("008", "incidents", "closed_at", _T, False),
    ("010", "incidents", "reason", "text", True),
    ("010", "incidents", "purpose", "text", True),
    ("010", "incidents", "created_by", "bigint", False),
    ("008", "incident_investigation_notes", "id", "bigint", True),
    ("008", "incident_investigation_notes", "incident_id", "bigint", True),
    ("008", "incident_investigation_notes", "author_user_id", "bigint", False),
    ("008", "incident_investigation_notes", "note", "text", True),
    ("008", "incident_investigation_notes", "created_at", _T, True),
    ("008", "notification_preferences", "user_id", "bigint", True),
    ("008", "notification_preferences", "email_enabled", "boolean", True),
    ("008", "notification_preferences", "sms_enabled", "boolean", True),
    ("008", "notification_preferences", "mobile_phone_ciphertext", "bytea", False),
    ("008", "notification_preferences", "mobile_phone_last_four", "character(4)", False),
    ("008", "notification_preferences", "mobile_phone_verified_at", _T, False),
    ("008", "notification_preferences", "created_at", _T, True),
    ("008", "notification_preferences", "updated_at", _T, True),
    ("008", "notification_outbox", "id", "bigint", True),
    ("008", "notification_outbox", "alert_id", "bigint", True),
    ("011", "notification_outbox", "alert_id", "bigint", False),
    ("008", "notification_outbox", "recipient_user_id", "bigint", True),
    ("008", "notification_outbox", "channel", "character varying(10)", True),
    ("008", "notification_outbox", "status", "character varying(24)", True),
    ("008", "notification_outbox", "idempotency_key", "character varying(200)", True),
    ("008", "notification_outbox", "attempt_count", "integer", True),
    ("008", "notification_outbox", "next_attempt_at", _T, False),
    ("008", "notification_outbox", "last_attempt_at", _T, False),
    ("008", "notification_outbox", "provider_message_id", "character varying(255)", False),
    ("008", "notification_outbox", "failure_code", "character varying(100)", False),
    ("008", "notification_outbox", "provider_accepted_at", _T, False),
    ("008", "notification_outbox", "delivered_at", _T, False),
    ("008", "notification_outbox", "created_at", _T, True),
    ("008", "notification_outbox", "updated_at", _T, True),
    ("011", "notification_outbox", "incident_id", "bigint", False),
    ("011", "notification_outbox", "failure_reason", "text", False),
    ("008", "alert_evaluator_state", "capture_id", "character varying(64)", True),
    ("008", "alert_evaluator_state", "last_packet_id", "bigint", True),
    ("008", "alert_evaluator_state", "active_flow_state", "jsonb", True),
    ("008", "alert_evaluator_state", "event_time_watermark", _T, False),
    ("008", "alert_evaluator_state", "finalized_at", _T, False),
    ("008", "alert_evaluator_state", "updated_at", _T, True),
    ("008", "module5_operational_gates", "id", "smallint", True),
    ("008", "module5_operational_gates", "model_validation_approved", "boolean", True),
    ("008", "module5_operational_gates", "risk_threshold_approved", "boolean", True),
    ("008", "module5_operational_gates", "operational_enabled", "boolean", True),
    ("008", "module5_operational_gates", "updated_by", "bigint", False),
    ("008", "module5_operational_gates", "updated_at", _T, True),
    ("010", "incident_status_history", "id", "bigint", True),
    ("010", "incident_status_history", "incident_id", "bigint", True),
    ("010", "incident_status_history", "previous_status", "character varying(20)", False),
    ("010", "incident_status_history", "new_status", "character varying(20)", True),
    ("010", "incident_status_history", "changed_by_user_id", "bigint", False),
    ("010", "incident_status_history", "changed_at", _T, True),
]

# (from_version, to_version_exclusive_or_None, name, table, contype, definition)
EXPECTED_CONSTRAINTS = [
    ("001", None, "roles_pkey", "roles", "p", "PRIMARY KEY (id)"),
    ("001", None, "roles_role_name_key", "roles", "u", "UNIQUE (role_name)"),
    ("001", None, "permissions_pkey", "permissions", "p", "PRIMARY KEY (id)"),
    ("001", None, "permissions_permission_code_key", "permissions", "u", "UNIQUE (permission_code)"),
    ("001", None, "role_permissions_pkey", "role_permissions", "p", "PRIMARY KEY (role_id, permission_id)"),
    ("001", None, "role_permissions_role_id_fkey", "role_permissions", "f", "FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE"),
    ("001", None, "role_permissions_permission_id_fkey", "role_permissions", "f", "FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE"),
    ("001", None, "users_pkey", "users", "p", "PRIMARY KEY (id)"),
    ("001", None, "users_username_key", "users", "u", "UNIQUE (username)"),
    ("001", None, "users_email_key", "users", "u", "UNIQUE (email)"),
    ("001", None, "user_roles_pkey", "user_roles", "p", "PRIMARY KEY (user_id, role_id)"),
    ("001", None, "user_roles_user_id_fkey", "user_roles", "f", "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"),
    ("001", None, "user_roles_role_id_fkey", "user_roles", "f", "FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE"),
    ("001", None, "teams_pkey", "teams", "p", "PRIMARY KEY (id)"),
    ("001", None, "teams_team_name_key", "teams", "u", "UNIQUE (team_name)"),
    ("001", None, "teams_lead_user_id_fkey", "teams", "f", "FOREIGN KEY (lead_user_id) REFERENCES users(id) ON DELETE SET NULL"),
    ("001", None, "team_members_pkey", "team_members", "p", "PRIMARY KEY (team_id, user_id)"),
    ("001", None, "team_members_team_id_fkey", "team_members", "f", "FOREIGN KEY (team_id) REFERENCES teams(id) ON DELETE CASCADE"),
    ("001", None, "team_members_user_id_fkey", "team_members", "f", "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"),
    ("001", None, "audit_logs_pkey", "audit_logs", "p", "PRIMARY KEY (id)"),
    ("001", None, "audit_logs_actor_user_id_fkey", "audit_logs", "f", "FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL"),
    ("001", None, "refresh_tokens_pkey", "refresh_tokens", "p", "PRIMARY KEY (id)"),
    ("001", None, "refresh_tokens_token_hash_key", "refresh_tokens", "u", "UNIQUE (token_hash)"),
    ("001", None, "refresh_tokens_user_id_fkey", "refresh_tokens", "f", "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"),
    ("001b", None, "network_packets_pkey", "network_packets", "p", "PRIMARY KEY (id)"),
    ("004", None, "network_capture_sessions_pkey", "network_capture_sessions", "p", "PRIMARY KEY (id)"),
    ("004", None, "network_capture_sessions_started_by_user_id_fkey", "network_capture_sessions", "f", "FOREIGN KEY (started_by_user_id) REFERENCES users(id) ON DELETE SET NULL"),
    ("005", None, "network_alerts_pkey", "network_alerts", "p", "PRIMARY KEY (id)"),
    ("005", None, "network_alerts_acknowledged_by_fkey", "network_alerts", "f", "FOREIGN KEY (acknowledged_by) REFERENCES users(id) ON DELETE SET NULL"),
    ("005", None, "network_alerts_resolved_by_fkey", "network_alerts", "f", "FOREIGN KEY (resolved_by) REFERENCES users(id) ON DELETE SET NULL"),
    ("006", None, "security_clearance_levels_pkey", "security_clearance_levels", "p", "PRIMARY KEY (clearance_level)"),
    ("006", None, "security_clearance_levels_level_order_key", "security_clearance_levels", "u", "UNIQUE (level_order)"),
    ("006", None, "users_clearance_level_fkey", "users", "f", "FOREIGN KEY (clearance_level) REFERENCES security_clearance_levels(clearance_level)"),
    ("006", None, "security_resource_classifications_pkey", "security_resource_classifications", "p", "PRIMARY KEY (resource_key)"),
    ("006", None, "security_resource_classifications_classification_fkey", "security_resource_classifications", "f", "FOREIGN KEY (classification) REFERENCES security_clearance_levels(clearance_level)"),
    ("006", None, "security_resource_classifications_updated_by_fkey", "security_resource_classifications", "f", "FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL"),
    ("007", None, "suspicious_activity_reports_pkey", "suspicious_activity_reports", "p", "PRIMARY KEY (id)"),
    ("007", None, "suspicious_activity_reports_related_alert_id_fkey", "suspicious_activity_reports", "f", "FOREIGN KEY (related_alert_id) REFERENCES network_alerts(id) ON DELETE SET NULL"),
    ("007", None, "suspicious_activity_reports_reported_by_fkey", "suspicious_activity_reports", "f", "FOREIGN KEY (reported_by) REFERENCES users(id) ON DELETE SET NULL"),
    ("007", None, "suspicious_activity_reports_team_id_fkey", "suspicious_activity_reports", "f", "FOREIGN KEY (team_id) REFERENCES teams(id) ON DELETE SET NULL"),
    ("007", None, "suspicious_activity_report_decisions_pkey", "suspicious_activity_report_decisions", "p", "PRIMARY KEY (id)"),
    ("007", None, "suspicious_activity_report_decisions_report_id_key", "suspicious_activity_report_decisions", "u", "UNIQUE (report_id)"),
    ("007", None, "suspicious_activity_report_decisions_report_id_fkey", "suspicious_activity_report_decisions", "f", "FOREIGN KEY (report_id) REFERENCES suspicious_activity_reports(id) ON DELETE RESTRICT"),
    ("007", None, "suspicious_activity_report_decisions_team_id_fkey", "suspicious_activity_report_decisions", "f", "FOREIGN KEY (team_id) REFERENCES teams(id) ON DELETE SET NULL"),
    ("007", None, "suspicious_activity_report_decisions_reviewer_user_id_fkey", "suspicious_activity_report_decisions", "f", "FOREIGN KEY (reviewer_user_id) REFERENCES users(id) ON DELETE SET NULL"),
    ("008", None, "prediction_alerts_pkey", "prediction_alerts", "p", "PRIMARY KEY (id)"),
    ("008", "009", "prediction_alerts_capture_flow_unique", "prediction_alerts", "u", "UNIQUE (capture_id, flow_id)"),
    ("009", None, "prediction_alerts_flow_model_policy_unique", "prediction_alerts", "u", "UNIQUE (capture_id, flow_id, model_version, threshold_policy_version)"),
    ("008", None, "prediction_alerts_capture_id_fkey", "prediction_alerts", "f", "FOREIGN KEY (capture_id) REFERENCES network_capture_sessions(id) ON DELETE RESTRICT"),
    ("008", None, "incidents_pkey", "incidents", "p", "PRIMARY KEY (id)"),
    ("008", None, "incidents_alert_id_key", "incidents", "u", "UNIQUE (alert_id)"),
    ("008", None, "incidents_alert_id_fkey", "incidents", "f", "FOREIGN KEY (alert_id) REFERENCES prediction_alerts(id) ON DELETE RESTRICT"),
    ("008", None, "incident_investigation_notes_pkey", "incident_investigation_notes", "p", "PRIMARY KEY (id)"),
    ("008", None, "incident_investigation_notes_incident_id_fkey", "incident_investigation_notes", "f", "FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE RESTRICT"),
    ("008", None, "incident_investigation_notes_author_user_id_fkey", "incident_investigation_notes", "f", "FOREIGN KEY (author_user_id) REFERENCES users(id) ON DELETE SET NULL"),
    ("008", None, "notification_preferences_pkey", "notification_preferences", "p", "PRIMARY KEY (user_id)"),
    ("008", None, "notification_preferences_user_id_fkey", "notification_preferences", "f", "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"),
    ("008", None, "notification_outbox_pkey", "notification_outbox", "p", "PRIMARY KEY (id)"),
    ("008", None, "notification_outbox_idempotency_key_key", "notification_outbox", "u", "UNIQUE (idempotency_key)"),
    ("008", None, "notification_outbox_alert_user_channel_unique", "notification_outbox", "u", "UNIQUE (alert_id, recipient_user_id, channel)"),
    ("008", None, "notification_outbox_alert_id_fkey", "notification_outbox", "f", "FOREIGN KEY (alert_id) REFERENCES prediction_alerts(id) ON DELETE RESTRICT"),
    ("008", None, "notification_outbox_recipient_user_id_fkey", "notification_outbox", "f", "FOREIGN KEY (recipient_user_id) REFERENCES users(id) ON DELETE RESTRICT"),
    ("008", None, "alert_evaluator_state_pkey", "alert_evaluator_state", "p", "PRIMARY KEY (capture_id)"),
    ("008", None, "alert_evaluator_state_capture_id_fkey", "alert_evaluator_state", "f", "FOREIGN KEY (capture_id) REFERENCES network_capture_sessions(id) ON DELETE CASCADE"),
    ("008", None, "module5_operational_gates_pkey", "module5_operational_gates", "p", "PRIMARY KEY (id)"),
    ("008", None, "module5_operational_gates_updated_by_fkey", "module5_operational_gates", "f", "FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL"),
    ("010", None, "incidents_created_by_fkey", "incidents", "f", "FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL"),
    ("010", None, "incident_status_history_pkey", "incident_status_history", "p", "PRIMARY KEY (id)"),
    ("010", None, "incident_status_history_incident_id_fkey", "incident_status_history", "f", "FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE RESTRICT"),
    ("010", None, "incident_status_history_changed_by_user_id_fkey", "incident_status_history", "f", "FOREIGN KEY (changed_by_user_id) REFERENCES users(id) ON DELETE SET NULL"),
    ("011", None, "notification_outbox_incident_id_fkey", "notification_outbox", "f", "FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE RESTRICT"),
]

# (version, index_name, table, unique)
EXPECTED_INDEXES = [
    ("001", "idx_users_email", "users", False),
    ("001", "idx_users_status", "users", False),
    ("001", "idx_user_roles_role", "user_roles", False),
    ("001", "idx_team_members_user", "team_members", False),
    ("001", "idx_audit_timestamp", "audit_logs", False),
    ("001", "idx_audit_actor", "audit_logs", False),
    ("001", "idx_audit_action", "audit_logs", False),
    ("001", "idx_audit_status", "audit_logs", False),
    ("001", "idx_audit_target", "audit_logs", False),
    ("001", "idx_refresh_user", "refresh_tokens", False),
    ("001", "idx_refresh_expires", "refresh_tokens", False),
    ("002", "uq_network_packets_import_key", "network_packets", True),
    ("002", "idx_network_packets_timestamp", "network_packets", False),
    ("002", "idx_network_packets_source_ip", "network_packets", False),
    ("002", "idx_network_packets_destination_ip", "network_packets", False),
    ("002", "idx_network_packets_protocol", "network_packets", False),
    ("002", "idx_network_packets_direction", "network_packets", False),
    ("004", "idx_network_packets_capture_source", "network_packets", False),
    ("004", "idx_network_capture_sessions_status", "network_capture_sessions", False),
    ("005", "idx_network_alerts_status", "network_alerts", False),
    ("005", "idx_network_alerts_severity", "network_alerts", False),
    ("005", "idx_network_alerts_rule", "network_alerts", False),
    ("005", "idx_network_alerts_detected", "network_alerts", False),
    ("005", "idx_network_alerts_dedupe", "network_alerts", False),
    ("006", "idx_users_clearance_level", "users", False),
    ("007", "idx_suspicious_reports_team_status", "suspicious_activity_reports", False),
    ("007", "idx_suspicious_reports_reporter", "suspicious_activity_reports", False),
    ("007", "idx_suspicious_reports_related_alert", "suspicious_activity_reports", False),
    ("007", "idx_suspicious_report_decisions_reviewer", "suspicious_activity_report_decisions", False),
    ("008", "idx_prediction_alerts_detected", "prediction_alerts", False),
    ("008", "idx_prediction_alerts_priority_detected", "prediction_alerts", False),
    ("008", "idx_incidents_status_updated", "incidents", False),
    ("008", "idx_incident_notes_incident_created", "incident_investigation_notes", False),
    ("008", "idx_notification_outbox_dispatch", "notification_outbox", False),
    ("008", "idx_notification_outbox_recipient_history", "notification_outbox", False),
    ("008", "idx_live_packets_capture_cursor", "network_packets", False),
    ("010", "idx_incident_status_history_incident_changed", "incident_status_history", False),
    ("010", "idx_incident_status_history_initial_unique", "incident_status_history", True),
    ("011", "idx_notification_outbox_incident_user_channel", "notification_outbox", True),
    ("011", "idx_notification_outbox_incident_created", "notification_outbox", False),
]

EXPECTED_PERMISSIONS = {
    "001": (
        "dashboard.view", "profile.manage", "users.view", "users.create",
        "users.update", "users.activate", "users.assign_roles", "roles.view",
        "roles.manage", "teams.view", "teams.create", "teams.update",
        "teams.delete", "teams.manage_members", "audit.view",
    ),
    "003": ("network.view", "network.analyze", "reports.generate"),
    "005": ("alerts.view", "alerts.manage"),
    "006": ("security.clearance.manage",),
    "007": (
        "anomaly.reports.submit", "anomaly.reports.view",
        "anomaly.reports.review", "anomaly.reports.oversight",
    ),
    "008": ("incidents.view", "incidents.manage"),
}

# (version, function name, required normalized substring of its definition)
EXPECTED_FUNCTIONS = [
    ("012", "initialize_alert_evaluator_state", "where capture_id = new.id"),
]

_COLUMNS_SQL = (
    "SELECT c.relname AS table_name, a.attname AS column_name, "
    "format_type(a.atttypid, a.atttypmod) AS type_name, "
    "a.attnotnull AS notnull FROM pg_class c "
    "JOIN pg_namespace n ON n.oid = c.relnamespace "
    "JOIN pg_attribute a ON a.attrelid = c.oid "
    "WHERE n.nspname = 'public' AND c.relkind = 'r' "
    "AND a.attnum > 0 AND NOT a.attisdropped"
)
_CONSTRAINTS_SQL = (
    "SELECT con.conname AS conname, con.contype AS contype, "
    "c.relname AS table_name, pg_get_constraintdef(con.oid) AS definition "
    "FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid "
    "JOIN pg_namespace n ON n.oid = con.connamespace "
    "WHERE n.nspname = 'public'"
)
_INDEXES_SQL = (
    "SELECT indexname, tablename, indexdef FROM pg_indexes "
    "WHERE schemaname = 'public'"
)
_FUNCTIONS_SQL = (
    "SELECT p.proname AS proname, pg_get_functiondef(p.oid) AS definition "
    "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
    "WHERE n.nspname = 'public' AND p.proname = 'initialize_alert_evaluator_state'"
)


def _normalize_sql(value) -> str:
    return " ".join(str(value).lower().split())


def _expected_columns(upto_version):
    """{(table, column): (version, type, not_null)} with later overrides."""
    limit = version_key(upto_version) if upto_version else None
    expected = {}
    for version, table, column, type_name, not_null in EXPECTED_COLUMNS:
        if limit is not None and version_key(version) > limit:
            continue
        expected[(table, column)] = (version, type_name, not_null)
    return expected


def verify_structure(cur, upto_version=None) -> list:
    """Read-only comparison of actual catalog metadata against the
    expected schema contract. Returns a list of drift descriptions
    (empty when the structure matches). Never writes to the database."""
    failures = []
    expected_columns = _expected_columns(upto_version)

    cur.execute(_COLUMNS_SQL)
    actual_columns = {}
    actual_tables = set()
    for row in cur.fetchall() or []:
        actual_tables.add(row["table_name"])
        actual_columns[(row["table_name"], row["column_name"])] = (
            str(row["type_name"]).lower(),
            bool(row["notnull"]),
        )
    expected_tables = {}
    for (table, _column), (version, _t, _n) in expected_columns.items():
        expected_tables.setdefault(table, version)
    for table, version in sorted(expected_tables.items()):
        if table not in actual_tables:
            failures.append(
                f"[{version}] table public.{table} is missing"
            )
    for (table, column), (version, type_name, not_null) in sorted(
        expected_columns.items()
    ):
        if table not in actual_tables:
            continue
        actual = actual_columns.get((table, column))
        if actual is None:
            failures.append(
                f"[{version}] column public.{table}.{column} is missing"
            )
            continue
        actual_type, actual_notnull = actual
        if actual_type != type_name:
            failures.append(
                f"[{version}] column public.{table}.{column} has type "
                f"{actual_type}, expected {type_name}"
            )
        if actual_notnull != not_null:
            expected_word = "NOT NULL" if not_null else "nullable"
            actual_word = "NOT NULL" if actual_notnull else "nullable"
            failures.append(
                f"[{version}] column public.{table}.{column} is "
                f"{actual_word}, expected {expected_word}"
            )

    cur.execute(_CONSTRAINTS_SQL)
    actual_constraints = {
        row["conname"]: row for row in cur.fetchall() or []
    }
    limit = version_key(upto_version) if upto_version else None
    for version, to_version, name, table, contype, definition in EXPECTED_CONSTRAINTS:
        if limit is not None and version_key(version) > limit:
            continue
        if to_version is not None and (
            limit is None or limit >= version_key(to_version)
        ):
            continue
        if table not in actual_tables:
            continue
        actual = actual_constraints.get(name)
        if actual is None:
            failures.append(
                f"[{version}] constraint {name} on public.{table} is missing"
            )
            continue
        if (
            actual["table_name"] != table
            or actual["contype"] != contype
            or _normalize_sql(actual["definition"]) != _normalize_sql(definition)
        ):
            failures.append(
                f"[{version}] constraint {name} on public.{table} differs: "
                f"actual '{actual['definition']}', expected '{definition}'"
            )

    cur.execute(_INDEXES_SQL)
    actual_indexes = {
        row["indexname"]: row for row in cur.fetchall() or []
    }
    for version, name, table, unique in EXPECTED_INDEXES:
        if limit is not None and version_key(version) > limit:
            continue
        if table not in actual_tables:
            continue
        actual = actual_indexes.get(name)
        if actual is None:
            failures.append(
                f"[{version}] index {name} on public.{table} is missing"
            )
            continue
        actual_unique = _normalize_sql(actual["indexdef"]).startswith(
            "create unique index"
        )
        if actual["tablename"] != table or actual_unique != unique:
            failures.append(
                f"[{version}] index {name} differs: actual on "
                f"{actual['tablename']} unique={actual_unique}, expected "
                f"on {table} unique={unique}"
            )

    if limit is None or limit >= version_key("001"):
        if "permissions" in actual_tables:
            cur.execute("SELECT permission_code FROM public.permissions")
            actual_permissions = {
                row["permission_code"] for row in cur.fetchall() or []
            }
            for version, codes in EXPECTED_PERMISSIONS.items():
                if limit is not None and version_key(version) > limit:
                    continue
                for code in codes:
                    if code not in actual_permissions:
                        failures.append(
                            f"[{version}] permission seed '{code}' is missing"
                        )
        if "roles" in actual_tables:
            cur.execute("SELECT role_name FROM public.roles")
            actual_roles = {row["role_name"] for row in cur.fetchall() or []}
            for role in ("administrator", "security_analyst", "team_lead"):
                if role not in actual_roles:
                    failures.append(
                        f"[001] role seed '{role}' is missing"
                    )
    if (
        (limit is None or limit >= version_key("006"))
        and "security_clearance_levels" in actual_tables
    ):
        cur.execute(
            "SELECT clearance_level FROM public.security_clearance_levels"
        )
        actual_levels = {
            row["clearance_level"] for row in cur.fetchall() or []
        }
        for level in ("Public", "Internal", "Confidential", "Restricted"):
            if level not in actual_levels:
                failures.append(
                    f"[006] clearance level seed '{level}' is missing"
                )
    if (
        (limit is None or limit >= version_key("006"))
        and "security_resource_classifications" in actual_tables
    ):
        cur.execute(
            "SELECT resource_key FROM public.security_resource_classifications "
            "WHERE resource_key = 'network.alerts'"
        )
        if not cur.fetchone():
            failures.append(
                "[006] resource classification seed 'network.alerts' is missing"
            )
    if (
        (limit is None or limit >= version_key("008"))
        and "module5_operational_gates" in actual_tables
    ):
        cur.execute(
            "SELECT id FROM public.module5_operational_gates WHERE id = 1"
        )
        if not cur.fetchone():
            failures.append(
                "[008] singleton row module5_operational_gates id=1 is missing"
            )

    for version, name, marker in EXPECTED_FUNCTIONS:
        if limit is not None and version_key(version) > limit:
            continue
        cur.execute(_FUNCTIONS_SQL)
        rows = cur.fetchall() or []
        definition = rows[0]["definition"] if rows else ""
        if marker not in _normalize_sql(definition):
            failures.append(
                f"[{version}] function {name} is missing or does not "
                f"contain required logic '{marker}' (per-capture cursor)"
            )
    return failures


def _drift_error(failures) -> SchemaMigrationError:
    return SchemaMigrationError(
        "Schema drift detected (actual database structure differs from "
        "the applied migrations; matching checksums alone do not prove "
        "structure):\n- "
        + "\n- ".join(failures)
        + "\nCorrective action: restore each named object to the form "
        "created by its migration (repair from backup or rebuild the "
        "database by applying migrations in order). Do not edit "
        "schema_migrations rows to silence this check."
    )


# --- Baseline adoption probes -------------------------------------------------
# Each spec is verified with a read-only catalog/data query. Baseline to a
# version requires every probe for that version and all earlier versions.

def _probe_specs():
    def table(name):
        return ("table", (name,))

    def column(table_name, column_name):
        return ("column", (table_name, column_name))

    def constraint(name):
        return ("constraint", (name,))

    def index(name):
        return ("index", (name,))

    def permission(code):
        return ("permission", (code,))

    def permissions(codes):
        return ("permissions", (tuple(codes),))

    return {
        "001": [
            table("roles"),
            table("permissions"),
            table("role_permissions"),
            table("users"),
            table("user_roles"),
            table("teams"),
            table("team_members"),
            table("audit_logs"),
            table("refresh_tokens"),
            permissions(
                (
                    "dashboard.view", "profile.manage", "users.view",
                    "users.create", "users.update", "users.activate",
                    "users.assign_roles", "roles.view", "roles.manage",
                    "teams.view", "teams.create", "teams.update",
                    "teams.delete", "teams.manage_members", "audit.view",
                )
            ),
        ],
        "001b": [
            column("network_packets", "id"),
            column("network_packets", "packet_timestamp"),
            column("network_packets", "source_ip"),
            column("network_packets", "destination_ip"),
            column("network_packets", "source_port"),
            column("network_packets", "destination_port"),
            column("network_packets", "protocol"),
            column("network_packets", "packet_size"),
        ],
        "002": [
            column("network_packets", "capture_id"),
            column("network_packets", "frame_number"),
            column("network_packets", "protocol_confirmed"),
            column("network_packets", "protocol_confidence"),
            column("network_packets", "traffic_direction"),
            column("network_packets", "import_key"),
            index("uq_network_packets_import_key"),
        ],
        "003": [
            permissions(("network.view", "network.analyze", "reports.generate")),
        ],
        "004": [
            table("network_capture_sessions"),
            column("network_packets", "capture_source"),
        ],
        "005": [
            table("network_alerts"),
            permissions(("alerts.view", "alerts.manage")),
        ],
        "006": [
            table("security_clearance_levels"),
            table("security_resource_classifications"),
            column("users", "clearance_level"),
        ],
        "007": [
            table("suspicious_activity_reports"),
            table("suspicious_activity_report_decisions"),
        ],
        "008": [
            table("prediction_alerts"),
            table("incidents"),
            table("incident_investigation_notes"),
            table("notification_preferences"),
            table("notification_outbox"),
            table("alert_evaluator_state"),
            table("module5_operational_gates"),
            permissions(("incidents.view", "incidents.manage")),
            ("gates_row", ()),
        ],
        "009": [
            column("prediction_alerts", "prediction_rationale"),
            column("prediction_alerts", "prioritization_status"),
            column("prediction_alerts", "alert_mode"),
            constraint("prediction_alerts_flow_model_policy_unique"),
            ("nullable", ("prediction_alerts", "priority")),
        ],
        "010": [
            column("incidents", "reason"),
            column("incidents", "purpose"),
            column("incidents", "created_by"),
            table("incident_status_history"),
        ],
        "011": [
            column("notification_outbox", "incident_id"),
            column("notification_outbox", "failure_reason"),
            constraint("notification_outbox_exactly_one_event"),
        ],
        "012": [
            ("function_per_capture_cursor", ()),
        ],
    }


def baseline_supported_versions(migrations=None):
    migrations = migrations if migrations is not None else discover_migrations()
    probes = _probe_specs()
    return [m.version for m in migrations if m.version in probes]


def _probe_description(spec):
    kind, params = spec
    if kind == "table":
        return f"table public.{params[0]} exists"
    if kind == "column":
        return f"column public.{params[0]}.{params[1]} exists"
    if kind == "constraint":
        return f"constraint {params[0]} exists"
    if kind == "index":
        return f"index {params[0]} exists"
    if kind == "permission":
        return f"permission {params[0]} exists"
    if kind == "permissions":
        return f"permissions present: {', '.join(params[0])}"
    if kind == "gates_row":
        return "module5_operational_gates singleton row (id=1) exists"
    if kind == "nullable":
        return f"column public.{params[0]}.{params[1]} is nullable"
    if kind == "function_per_capture_cursor":
        return "function initialize_alert_evaluator_state uses per-capture cursor (WHERE capture_id = NEW.id)"
    return kind


def _probe_ok(cur, spec) -> bool:
    kind, params = spec
    if kind == "table":
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_name = %s) AS ok",
            params,
        )
    elif kind == "column":
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = %s "
            "AND column_name = %s) AS ok",
            params,
        )
    elif kind == "nullable":
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = %s "
            "AND column_name = %s AND is_nullable = 'YES') AS ok",
            params,
        )
    elif kind == "constraint":
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = %s) AS ok",
            params,
        )
    elif kind == "index":
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM pg_indexes "
            "WHERE schemaname = 'public' AND indexname = %s) AS ok",
            params,
        )
    elif kind == "permission":
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM permissions "
            "WHERE permission_code = %s) AS ok",
            params,
        )
    elif kind == "permissions":
        cur.execute(
            "SELECT COUNT(*) AS count FROM permissions "
            "WHERE permission_code = ANY(%s)",
            (list(params[0]),),
        )
        row = cur.fetchone()
        return bool(row and row["count"] >= len(params[0]))
    elif kind == "gates_row":
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM public.module5_operational_gates "
            "WHERE id = 1) AS ok"
        )
    elif kind == "function_per_capture_cursor":
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'public' "
            "AND p.proname = 'initialize_alert_evaluator_state' "
            "AND pg_get_functiondef(p.oid) LIKE '%WHERE capture_id = NEW.id%') AS ok"
        )
    else:  # pragma: no cover - defensive
        raise SchemaMigrationError(f"Unknown baseline probe kind: {kind}")
    row = cur.fetchone()
    return bool(row and row["ok"])


def baseline(conn, target_version, migrations=None) -> list:
    """Adopt an existing database at ``target_version`` without executing
    historical migrations. Verifies every required schema object for the
    target and all earlier versions, then records tracking rows for them
    (with the current files' checksums) in one transaction.

    The recorded checksum identifies the migration file as it exists now;
    it cannot prove the exact historical SQL that originally built the
    database. Callers/docs must state this limitation.
    """
    migrations = migrations if migrations is not None else discover_migrations()
    by_version = {m.version: m for m in migrations}
    if target_version not in by_version:
        raise SchemaMigrationError(
            f"Unknown migration version '{target_version}'. Known "
            f"versions: {', '.join(m.version for m in migrations)}."
        )
    probes = _probe_specs()
    unsupported = [m.version for m in migrations if m.version not in probes]
    target = by_version[target_version]
    cumulative = [m for m in migrations if m.sort_key() <= target.sort_key()]
    if any(m.version in unsupported for m in cumulative):
        bad = [m.version for m in cumulative if m.version in unsupported]
        raise SchemaMigrationError(
            f"Baseline is not supported for version(s) {', '.join(bad)} "
            "because their schema cannot be verified reliably; refusing."
        )

    ensure_tracking_table(conn)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT pg_advisory_xact_lock(%s)", (ADVISORY_LOCK_KEY,)
            )
            applied = _get_applied(cur)
            if applied:
                raise SchemaMigrationError(
                    "Baseline refused: schema_migrations already contains "
                    "records; baseline is only for databases with no "
                    "migration history recorded."
                )
            failures = []
            for migration in cumulative:
                for spec in probes[migration.version]:
                    if not _probe_ok(cur, spec):
                        failures.append(
                            f"{migration.version}: {_probe_description(spec)}"
                        )
            if not failures:
                # Full structural contract (types, nullability,
                # constraints, indexes, seeds) up to the claimed version;
                # probes above only establish object existence.
                failures = [
                    f"drift: {failure}"
                    for failure in verify_structure(
                        cur, upto_version=target_version
                    )
                ]
            if failures:
                raise SchemaMigrationError(
                    "Baseline refused: required schema objects for version "
                    f"{target_version} are missing/incompatible:\n- "
                    + "\n- ".join(failures)
                )
            for migration in cumulative:
                cur.execute(
                    "INSERT INTO public.schema_migrations "
                    "(version, filename, checksum) VALUES (%s, %s, %s)",
                    (
                        migration.version,
                        migration.filename,
                        migration.checksum,
                    ),
                )
        conn.commit()
    except SchemaMigrationError:
        conn.rollback()
        raise
    except Exception as exc:
        conn.rollback()
        raise SchemaMigrationError(
            f"Baseline to version {target_version} failed and was rolled "
            f"back: {exc}"
        ) from exc
    return [m.version for m in cumulative]
