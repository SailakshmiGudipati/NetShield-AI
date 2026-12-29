import copy
import hashlib
import threading
import unittest
from datetime import datetime, timedelta, timezone
from itertools import product
from pathlib import Path
from unittest.mock import patch

import numpy as np
import psycopg2

from app.repositories import alert_management_repo
from app.repositories import live_flow_evaluator_repo
from app.routers.alert_management import prediction_alerts as prediction_alerts_route
from app.config import Settings
from app.services import intrusion_ml
from app.services.live_flow_evaluator import LiveFlowEvaluator

MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "008_module5_alert_management.sql"
)
PREDICTION_MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "009_module5_prediction_alerts.sql"
)

START = datetime(2026, 5, 1, tzinfo=timezone.utc)
DEFAULT_GATES = object()


def packet(packet_id, timestamp, capture_source="live_capture", **updates):
    return {
        "id": packet_id,
        "capture_id": "capture-live",
        "capture_source": capture_source,
        "packet_timestamp": timestamp,
        "frame_number": packet_id,
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "source_port": 51000,
        "destination_port": 443,
        "protocol": "TCP",
        **updates,
    }


def unique_flow_packet(packet_id, timestamp):
    return packet(
        packet_id,
        timestamp,
        source_ip=f"192.0.2.{10 + packet_id}",
        source_port=10_000 + packet_id,
    )


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.result = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params=None):
        normalized = " ".join(query.split())
        self.connection.queries.append(normalized)
        db = self.connection.working

        if "pg_try_advisory_xact_lock" in normalized:
            self.result = {"acquired": self.connection.lock_acquired}
        elif "SELECT s.id" in normalized:
            self.result = [
                {"id": capture_id}
                for capture_id, capture in db["captures"].items()
                if capture["status"] == "running"
                or (
                    capture["status"] in {"stopped", "failed"}
                    and db["states"].get(capture_id, {}).get("finalized_at") is None
                )
            ]
        elif "SELECT status FROM network_capture_sessions" in normalized:
            capture = db["captures"].get(params[0])
            self.result = {"status": capture["status"]} if capture else None
        elif "SELECT last_packet_id, active_flow_state" in normalized:
            self.result = copy.deepcopy(db["states"].get(params[0]))
        elif "FROM module5_operational_gates" in normalized:
            if self.connection.gate_lookup_error:
                raise psycopg2.OperationalError("database unavailable")
            self.result = copy.deepcopy(self.connection.gates)
        elif "SELECT COALESCE(MAX(id), 0)" in normalized:
            capture_id = params[0]
            max_id = max(
                (
                    row["id"]
                    for row in db["packets"]
                    if row["capture_id"] == capture_id
                    and row["capture_source"] == "live_capture"
                ),
                default=0,
            )
            self.result = {"max_packet_id": max_id}
        elif "INSERT INTO alert_evaluator_state" in normalized:
            db["states"].setdefault(
                params[0],
                {
                    "last_packet_id": params[1],
                    "active_flow_state": [],
                    "event_time_watermark": None,
                    "finalized_at": None,
                },
            )
            self.result = None
        elif "SELECT EXISTS" in normalized and "FROM public.network_packets" in normalized:
            capture_id, cursor_id = params
            self.result = {
                "has_more": any(
                    row["capture_id"] == capture_id
                    and row["capture_source"] == "live_capture"
                    and row["id"] > cursor_id
                    for row in db["packets"]
                )
            }
        elif "SELECT MIN(packet_timestamp)" in normalized:
            capture_id, cursor_id, watermark, _ = params
            timestamps = []
            for row in db["packets"]:
                if (
                    row["capture_id"] != capture_id
                    or row["capture_source"] != "live_capture"
                    or row["id"] <= cursor_id
                ):
                    continue
                timestamp = intrusion_ml.parse_packet_timestamp(
                    row.get("packet_timestamp")
                )
                if timestamp is not None and (
                    watermark is None or timestamp > watermark
                ):
                    timestamps.append(timestamp)
            self.result = {
                "earliest_pending_timestamp": min(timestamps, default=None)
            }
        elif "FROM public.network_packets" in normalized:
            capture_id, cursor_id, limit = params
            self.result = [
                copy.deepcopy(row)
                for row in db["packets"]
                if row["capture_id"] == capture_id
                and row["capture_source"] == "live_capture"
                and row["id"] > cursor_id
            ][:limit]
        elif "UPDATE alert_evaluator_state" in normalized:
            active = params[1].adapted
            db["states"][params[4]] = {
                "last_packet_id": params[0],
                "active_flow_state": copy.deepcopy(active),
                "event_time_watermark": params[2],
                "finalized_at": (
                    "now" if params[3]
                    else db["states"][params[4]].get("finalized_at")
                ),
            }
            if self.connection.fail_update_once:
                self.connection.fail_update_once = False
                raise RuntimeError("state update failed")
            self.result = None
        elif "INSERT INTO prediction_alerts" in normalized:
            columns = (
                "capture_id",
                "flow_id",
                "model_version",
                "source_ip",
                "destination_ip",
                "source_port",
                "destination_port",
                "protocol",
                "attack_probability",
                "risk_score",
                "predicted_class",
                "priority",
                "priority_reason",
                "threshold_policy_version",
                "detected_at",
                "prediction_rationale",
                "prioritization_status",
                "alert_mode",
            )
            row = dict(zip(columns, params))
            row["capture_source"] = "live_capture"
            identity = (
                row["capture_id"],
                row["flow_id"],
                row["model_version"],
                row["threshold_policy_version"],
            )
            existing = {
                (
                    alert["capture_id"],
                    alert["flow_id"],
                    alert["model_version"],
                    alert["threshold_policy_version"],
                )
                for alert in db["prediction_alerts"]
            }
            if identity in existing:
                self.result = None
            else:
                row["id"] = len(db["prediction_alerts"]) + 1
                row["created_at"] = datetime.now(timezone.utc)
                db["prediction_alerts"].append(row)
                self.result = {"id": row["id"]}
        elif "SELECT capture_source, alert_mode FROM prediction_alerts" in normalized:
            alert = next(
                (
                    row for row in db["prediction_alerts"]
                    if row["id"] == params[0]
                ),
                None,
            )
            self.result = (
                {
                    "capture_source": alert["capture_source"],
                    "alert_mode": alert["alert_mode"],
                }
                if alert
                else None
            )
        elif "FROM notification_preferences" in normalized:
            self.result = []
        elif "SELECT COUNT(*) AS total FROM prediction_alerts" in normalized:
            self.result = {"total": len(db["prediction_alerts"])}
        elif "FROM prediction_alerts" in normalized:
            limit, offset = params
            rows = sorted(
                db["prediction_alerts"],
                key=lambda row: (row["created_at"], row["id"]),
                reverse=True,
            )
            self.result = copy.deepcopy(rows[offset:offset + limit])
        else:
            raise AssertionError(f"Unexpected query: {normalized}")

    def fetchone(self):
        return self.result

    def fetchall(self):
        return self.result


class FakeConnection:
    def __init__(
        self,
        capture_status="running",
        packets=None,
        states=None,
        gates=DEFAULT_GATES,
        gate_lookup_error=False,
    ):
        self.committed = {
            "captures": {"capture-live": {"status": capture_status}},
            "packets": list(packets or []),
            "states": copy.deepcopy(states or {}),
            "prediction_alerts": [],
        }
        self.working = None
        self.lock_acquired = True
        self.queries = []
        self.fail_update_once = False
        self.gates = (
            {
                "model_validation_approved": False,
                "risk_threshold_approved": False,
                "operational_enabled": False,
            }
            if gates is DEFAULT_GATES
            else gates
        )
        self.gate_lookup_error = gate_lookup_error

    def __enter__(self):
        self.working = copy.deepcopy(self.committed)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.committed = self.working
        self.working = None
        return False

    def cursor(self):
        return FakeCursor(self)

    def rollback(self):
        self.working = None


def initial_state(last_packet_id=0, active_flow_state=None):
    return {
        "capture-live": {
            "last_packet_id": last_packet_id,
            "active_flow_state": active_flow_state or [],
            "event_time_watermark": None,
            "finalized_at": None,
        }
    }


class FixedProbabilityModel:
    classes_ = np.asarray([0, 1])

    def predict_proba(self, matrix):
        return np.tile(np.asarray([[0.2, 0.8]]), (len(matrix), 1))


class Module5PredictionAlertTests(unittest.TestCase):
    def metadata(self, thresholds_approved=False):
        if thresholds_approved:
            return {
                "model_version": "test-model-v1",
                "risk_thresholds": {"low_max": 20.0, "high_min": 80.0},
                "risk_threshold_status": "owner_reviewed",
                "local_validation": "not_validated",
            }
        return {
            "model_version": "test-model-v1",
            "risk_thresholds": None,
            "risk_threshold_status": "pending_review",
            "local_validation": "not_validated",
        }

    def run_evaluation(self, conn, thresholds_approved=False):
        bundle = {"model": FixedProbabilityModel()}
        with patch.object(
            intrusion_ml,
            "load_model_bundle",
            return_value=(bundle, self.metadata(thresholds_approved)),
        ):
            return live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=130),
            )

    def live_flow_packets(self):
        return [packet(1, START), packet(2, START + timedelta(seconds=1))]

    def test_prediction_alert_persists_actual_module4_evidence_as_prediction_only(self):
        conn = FakeConnection(
            capture_status="stopped",
            packets=self.live_flow_packets(),
            states=initial_state(),
        )

        result = self.run_evaluation(conn)

        self.assertEqual(result["prediction_alerts_created"], 1)
        self.assertEqual(len(conn.committed["prediction_alerts"]), 1)
        alert = conn.committed["prediction_alerts"][0]
        self.assertEqual(alert["flow_id"], intrusion_ml.build_packet_flows(
            self.live_flow_packets()
        )[0][0]["flow_id"])
        self.assertEqual(alert["model_version"], "test-model-v1")
        self.assertEqual(alert["capture_source"], "live_capture")
        self.assertEqual(alert["source_ip"], "192.0.2.10")
        self.assertEqual(alert["destination_ip"], "198.51.100.20")
        self.assertEqual(alert["source_port"], 51000)
        self.assertEqual(alert["destination_port"], 443)
        self.assertEqual(alert["attack_probability"], 0.8)
        self.assertEqual(alert["risk_score"], 8.0)
        self.assertEqual(alert["predicted_class"], "ATTACK")
        self.assertIsNone(alert["priority"])
        self.assertEqual(
            alert["prioritization_status"],
            "PENDING_THRESHOLD_APPROVAL",
        )
        self.assertEqual(alert["alert_mode"], "prediction_only")
        self.assertEqual(
            alert["threshold_policy_version"],
            "pending-threshold-approval",
        )
        self.assertIn("CICIDS2017 benchmark estimate", alert["prediction_rationale"])
        self.assertIn("This is a prediction, not a confirmed threat.", alert["prediction_rationale"])
        self.assertTrue(alert["created_at"])

    def test_historical_packets_never_create_prediction_alerts(self):
        conn = FakeConnection(
            capture_status="stopped",
            packets=[
                packet(1, START, capture_source="historical_import"),
                packet(
                    2,
                    START + timedelta(seconds=1),
                    capture_source="historical_import",
                ),
            ],
            states=initial_state(),
        )

        with patch.object(intrusion_ml, "load_model_bundle") as load_bundle:
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=130),
            )

        self.assertEqual(result["prediction_alerts_created"], 0)
        self.assertEqual(conn.committed["prediction_alerts"], [])
        load_bundle.assert_not_called()

    def test_historical_packets_are_excluded_from_live_flow_evidence(self):
        live_rows = self.live_flow_packets()
        conn = FakeConnection(
            capture_status="stopped",
            packets=[
                live_rows[0],
                packet(
                    2,
                    START + timedelta(milliseconds=500),
                    capture_source="historical_import",
                    source_ip="203.0.113.99",
                    source_port=59999,
                ),
                packet(3, START + timedelta(seconds=1)),
            ],
            states=initial_state(),
        )

        result = self.run_evaluation(conn)

        self.assertEqual(result["prediction_alerts_created"], 1)
        alert = conn.committed["prediction_alerts"][0]
        expected_flow_id = intrusion_ml.build_packet_flows(live_rows)[0][0]["flow_id"]
        self.assertEqual(alert["flow_id"], expected_flow_id)
        self.assertEqual(alert["source_ip"], "192.0.2.10")
        self.assertEqual(alert["capture_source"], "live_capture")

    def test_prediction_alert_retry_and_restart_do_not_duplicate_evidence(self):
        conn = FakeConnection(
            capture_status="stopped",
            packets=self.live_flow_packets(),
            states=initial_state(),
        )
        conn.fail_update_once = True

        with patch.object(
            intrusion_ml,
            "load_model_bundle",
            return_value=(
                {"model": FixedProbabilityModel()},
                self.metadata(),
            ),
        ):
            with self.assertRaises(RuntimeError):
                live_flow_evaluator_repo.evaluate_capture(
                    conn,
                    "capture-live",
                    now=START + timedelta(seconds=130),
                )
            self.assertEqual(conn.committed["prediction_alerts"], [])
            self.assertEqual(
                conn.committed["states"]["capture-live"]["last_packet_id"],
                0,
            )
            retried = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=130),
            )

        self.assertEqual(retried["prediction_alerts_created"], 1)
        self.assertEqual(len(conn.committed["prediction_alerts"]), 1)
        restarted = FakeConnection(
            capture_status="stopped",
            packets=self.live_flow_packets(),
            states=conn.committed["states"],
            gates=conn.gates,
        )
        restarted.committed["prediction_alerts"] = copy.deepcopy(
            conn.committed["prediction_alerts"]
        )
        restarted_result = live_flow_evaluator_repo.evaluate_capture(
            restarted,
            "capture-live",
            now=START + timedelta(seconds=131),
        )
        self.assertEqual(restarted_result["status"], "complete")
        self.assertEqual(len(restarted.committed["prediction_alerts"]), 1)

    def test_transactional_deduplication_uses_flow_model_and_policy_identity(self):
        flows, _ = intrusion_ml.build_packet_flows(self.live_flow_packets())
        with patch.object(
            intrusion_ml,
            "load_model_bundle",
            return_value=(
                {"model": FixedProbabilityModel()},
                self.metadata(),
            ),
        ):
            scoring_result = intrusion_ml.score_finalized_flows(flows)

        conn = FakeConnection()
        with conn:
            with conn.cursor() as cursor:
                gate_state = alert_management_repo.get_operational_gates(conn)
                self.assertEqual(
                    alert_management_repo.persist_prediction_alerts(
                        cursor,
                        scoring_result,
                        gate_state,
                    ),
                    1,
                )
                self.assertEqual(
                    alert_management_repo.persist_prediction_alerts(
                        cursor,
                        scoring_result,
                        gate_state,
                    ),
                    0,
                )
                new_model = {**scoring_result, "model_version": "test-model-v2"}
                self.assertEqual(
                    alert_management_repo.persist_prediction_alerts(
                        cursor,
                        new_model,
                        gate_state,
                    ),
                    1,
                )
                new_policy = {
                    **scoring_result,
                    "threshold_policy_version": "policy-v2",
                }
                self.assertEqual(
                    alert_management_repo.persist_prediction_alerts(
                        cursor,
                        new_policy,
                        gate_state,
                    ),
                    1,
                )

        self.assertEqual(len(conn.committed["prediction_alerts"]), 3)

    def test_prioritization_uses_approved_module4_policy_without_inventing_categories(self):
        conn = FakeConnection(
            capture_status="stopped",
            packets=self.live_flow_packets(),
            states=initial_state(),
            gates={
                "model_validation_approved": False,
                "risk_threshold_approved": True,
                "operational_enabled": False,
            },
        )

        self.run_evaluation(conn, thresholds_approved=True)

        alert = conn.committed["prediction_alerts"][0]
        self.assertEqual(alert["priority"], "High")
        self.assertEqual(alert["prioritization_status"], "PRIORITIZED")
        self.assertEqual(alert["alert_mode"], "prediction_only")
        self.assertTrue(
            alert["threshold_policy_version"].startswith("risk-thresholds-v1-")
        )

    def test_all_three_gates_are_required_for_operational_alert_mode(self):
        keys = (
            "model_validation_approved",
            "risk_threshold_approved",
            "operational_enabled",
        )
        for values in product((False, True), repeat=3):
            with self.subTest(gates=values):
                conn = FakeConnection(
                    capture_status="stopped",
                    packets=self.live_flow_packets(),
                    states=initial_state(),
                    gates=dict(zip(keys, values)),
                )
                self.run_evaluation(conn, thresholds_approved=True)

                alert = conn.committed["prediction_alerts"][0]
                self.assertEqual(
                    alert["alert_mode"],
                    "operational" if all(values) else "prediction_only",
                )
                self.assertFalse(any(
                    "INSERT INTO incidents" in query
                    or "INSERT INTO notification_outbox" in query
                    for query in conn.queries
                ))

    def test_missing_or_unavailable_gates_roll_back_state_and_prediction_evidence(self):
        for gate_options in ({"gates": None}, {"gate_lookup_error": True}):
            with self.subTest(gate_options=gate_options):
                conn = FakeConnection(
                    capture_status="stopped",
                    packets=self.live_flow_packets(),
                    states=initial_state(),
                    **gate_options,
                )
                original_state = copy.deepcopy(conn.committed["states"])

                with patch.object(
                    intrusion_ml,
                    "load_model_bundle",
                    return_value=(
                        {"model": FixedProbabilityModel()},
                        self.metadata(),
                    ),
                ):
                    with self.assertRaises(
                        alert_management_repo.PredictionGateUnavailable
                    ):
                        live_flow_evaluator_repo.evaluate_capture(
                            conn,
                            "capture-live",
                            now=START + timedelta(seconds=130),
                        )

                self.assertEqual(conn.committed["states"], original_state)
                self.assertEqual(conn.committed["prediction_alerts"], [])

    def test_prediction_alert_list_keeps_gate_state_and_evidence_separate(self):
        conn = FakeConnection(
            capture_status="stopped",
            packets=self.live_flow_packets(),
            states=initial_state(),
        )
        self.run_evaluation(conn)

        result = prediction_alerts_route(
            user=object(),
            conn=conn,
            limit=10,
            offset=0,
        )

        self.assertEqual(result["total"], 1)
        self.assertEqual(result["gate_state"], "available")
        self.assertFalse(result["operational_alert_generation_enabled"])
        self.assertEqual(result["items"][0]["alert_mode"], "prediction_only")

    def test_prediction_migration_supports_pending_priority_and_policy_identity(self):
        migration = PREDICTION_MIGRATION_PATH.read_text(encoding="utf-8")
        normalized = " ".join(migration.lower().split())
        self.assertIn("ALTER COLUMN priority DROP NOT NULL", migration)
        self.assertIn("prediction_rationale TEXT", migration)
        self.assertIn(
            "UNIQUE (capture_id, flow_id, model_version, threshold_policy_version)",
            migration,
        )
        self.assertIn("'PENDING_THRESHOLD_APPROVAL'", migration)
        self.assertIn("DEFAULT 'prediction_only'", migration)
        self.assertIn(
            "check (prioritization_status in ( 'pending_threshold_approval', 'prioritized' ))",
            normalized,
        )
        self.assertIn(
            "check (alert_mode in ('prediction_only', 'operational'))",
            normalized,
        )
        self.assertNotIn("CREATE TABLE", migration)

    def test_prediction_migration_supports_empty_stage1_schema(self):
        migration = " ".join(
            PREDICTION_MIGRATION_PATH.read_text(encoding="utf-8").lower().split()
        )
        for column in ("prediction_rationale", "prioritization_status", "alert_mode"):
            self.assertIn(
                f"add column if not exists {column}",
                migration,
            )
        self.assertLess(
            migration.index("update prediction_alerts set prediction_rationale"),
            migration.index("alter column prediction_rationale set not null"),
        )
        self.assertLess(
            migration.index("update prediction_alerts set prioritization_status"),
            migration.index("alter column prioritization_status set not null"),
        )
        self.assertLess(
            migration.index("update prediction_alerts set alert_mode"),
            migration.index("alter column alert_mode set not null"),
        )
        self.assertIn(
            "alter column prioritization_status set default "
            "'pending_threshold_approval'",
            migration,
        )
        self.assertIn(
            "alter column alert_mode set default 'prediction_only'",
            migration,
        )
        self.assertIn("alter column prediction_rationale set not null", migration)
        self.assertIn("prediction_alerts_priority_state_consistent", migration)
        self.assertIn("prediction_alerts_operational_priority_required", migration)

    def test_prediction_migration_backfills_populated_stage1_schema(self):
        migration = " ".join(
            PREDICTION_MIGRATION_PATH.read_text(encoding="utf-8").lower().split()
        )
        rationale_backfill = migration.index(
            "update prediction_alerts set prediction_rationale"
        )
        status_backfill = migration.index(
            "update prediction_alerts set prioritization_status"
        )
        mode_backfill = migration.index("update prediction_alerts set alert_mode")
        rationale_constraint = migration.index(
            "alter column prediction_rationale set not null"
        )
        status_constraint = migration.index(
            "alter column prioritization_status set not null"
        )
        mode_constraint = migration.index("alter column alert_mode set not null")

        self.assertIn("priority_reason", migration[rationale_backfill:rationale_constraint])
        self.assertIn(
            "when priority is null then 'pending_threshold_approval' "
            "else 'prioritized'",
            migration[status_backfill:status_constraint],
        )
        self.assertIn(
            "set alert_mode = 'prediction_only' where alert_mode is null",
            migration[mode_backfill:mode_constraint],
        )
        self.assertLess(rationale_backfill, rationale_constraint)
        self.assertLess(status_backfill, status_constraint)
        self.assertLess(mode_backfill, mode_constraint)
        self.assertNotIn("set priority =", migration)


class Module5LiveFlowAggregationTests(unittest.TestCase):
    def test_existing_module4_flow_id_is_preserved(self):
        flows, unsupported = intrusion_ml.build_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        self.assertEqual(unsupported, 0)
        identity = (
            "capture-live|2026-05-01T00:00:00+00:00|"
            "192.0.2.10:51000|198.51.100.20:443|6"
        )
        expected = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
        self.assertEqual(flows[0]["flow_id"], expected)

    def test_migration_initializes_cursor_at_registration_without_backfill(self):
        migration = MIGRATION_PATH.read_text(encoding="utf-8")
        self.assertIn("CREATE TRIGGER network_capture_alert_evaluator_state", migration)
        self.assertIn(
            "(SELECT COALESCE(MAX(id), 0) FROM public.network_packets)",
            migration,
        )
        self.assertIn("capture_source = 'live_capture'", migration)
        self.assertIn("MODULE5_LIVE_EVALUATOR_ENABLED", (
            Path(__file__).resolve().parents[1] / "app" / "config.py"
        ).read_text(encoding="utf-8"))
        self.assertIn(
            "capture_id VARCHAR(64) NOT NULL\n"
            "        REFERENCES network_capture_sessions(id) ON DELETE RESTRICT",
            migration,
        )
        self.assertIn("finalized_at TIMESTAMPTZ", migration)
        self.assertIn("event_time_watermark TIMESTAMPTZ", migration)
        self.assertIn(
            "MODULE5_MAX_ACTIVE_FLOWS_PER_CAPTURE",
            (
                Path(__file__).resolve().parents[1]
                / "app"
                / "config.py"
            ).read_text(encoding="utf-8"),
        )

    def test_active_flow_survives_polling_and_finalizes_after_idle_timeout(self):
        first_flows, state, unsupported = intrusion_ml.aggregate_packet_flows(
            [packet(1, START), packet(2, START + timedelta(seconds=1))],
        )
        self.assertEqual(first_flows, [])
        self.assertEqual(unsupported, 0)
        self.assertEqual(len(state), 1)

        second_flows, state, unsupported = intrusion_ml.aggregate_packet_flows(
            [packet(3, START + timedelta(seconds=2))],
            active_flow_state=state,
            idle_before=START + timedelta(seconds=122),
        )
        self.assertEqual(second_flows, [])
        self.assertEqual(unsupported, 0)
        self.assertEqual(len(state), 1)

        final_flows, state, unsupported = intrusion_ml.aggregate_packet_flows(
            [],
            active_flow_state=state,
            idle_before=START + timedelta(seconds=122, milliseconds=1),
        )
        self.assertEqual(len(final_flows), 1)
        self.assertEqual(final_flows[0]["packet_count"], 3)
        self.assertEqual(state, [])
        self.assertEqual(unsupported, 0)

    def test_out_of_order_timestamps_match_batch_flow_features(self):
        later = packet(1, START + timedelta(seconds=2))
        earlier = packet(
            2,
            START + timedelta(seconds=1),
            source_ip="198.51.100.20",
            destination_ip="192.0.2.10",
            source_port=443,
            destination_port=51000,
        )
        batch_flows, _ = intrusion_ml.build_packet_flows([later, earlier])
        _, state, _ = intrusion_ml.aggregate_packet_flows([later])
        incremental_flows, state, _ = intrusion_ml.aggregate_packet_flows(
            [earlier],
            active_flow_state=state,
        )
        final_flows, state, _ = intrusion_ml.aggregate_packet_flows(
            [],
            active_flow_state=state,
            finalize_all=True,
        )
        incremental_flows.extend(final_flows)

        self.assertEqual(state, [])
        self.assertEqual(incremental_flows, batch_flows)

    def test_packet_before_idle_boundary_matches_batch_aggregation(self):
        rows = [
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
            packet(3, START + timedelta(seconds=120)),
        ]
        _, active, _ = intrusion_ml.aggregate_packet_flows(rows[:2])
        incremental, active, unsupported = intrusion_ml.aggregate_packet_flows(
            rows[2:],
            active_flow_state=active,
            idle_before=START + timedelta(seconds=120),
        )
        final, active, _ = intrusion_ml.aggregate_packet_flows(
            [],
            active_flow_state=active,
            finalize_all=True,
        )
        batch, _ = intrusion_ml.build_packet_flows(rows)

        self.assertEqual(unsupported, 0)
        self.assertEqual(active, [])
        self.assertEqual(incremental + final, batch)

    def test_packet_exactly_120_seconds_after_last_seen_stays_in_flow(self):
        rows = [
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
            packet(3, START + timedelta(seconds=121)),
        ]
        _, active, _ = intrusion_ml.aggregate_packet_flows(rows[:2])
        flows, active, unsupported = intrusion_ml.aggregate_packet_flows(
            rows[2:],
            active_flow_state=active,
            idle_before=START + timedelta(seconds=121),
        )

        self.assertEqual(flows, [])
        self.assertEqual(unsupported, 0)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["packet_count"], 3)

    def test_packet_just_after_120_second_gap_starts_separate_flow(self):
        rows = [
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
            packet(3, START + timedelta(seconds=121, microseconds=1)),
        ]
        _, active, _ = intrusion_ml.aggregate_packet_flows(rows[:2])
        finalized, active, unsupported, watermark = (
            intrusion_ml.aggregate_packet_flows_with_watermark(
                rows[2:],
                active_flow_state=active,
                idle_before=rows[2]["packet_timestamp"],
            )
        )

        self.assertEqual(unsupported, 0)
        self.assertEqual(len(finalized), 1)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["packet_count"], 1)
        self.assertEqual(watermark, START + timedelta(seconds=121))

    def test_capture_stop_finalizes_active_flow(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            capture_status="stopped",
            packets=[],
            states=initial_state(2, active),
        )

        with patch(
            "app.services.intrusion_ml.score_finalized_flows",
            return_value={"items": [{"flow_id": "scored"}]},
        ) as score:
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=2),
            )

        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["scored_flows"], 1)
        self.assertEqual(conn.committed["states"]["capture-live"]["active_flow_state"], [])
        self.assertEqual(
            conn.committed["states"]["capture-live"]["finalized_at"],
            "now",
        )
        score.assert_called_once()

    def test_failed_capture_finalizes_and_is_not_rescanned(self):
        conn = FakeConnection(capture_status="failed", states=initial_state())
        with conn:
            capture_ids = live_flow_evaluator_repo.list_evaluable_captures(conn)
        self.assertEqual(capture_ids, ["capture-live"])
        result = live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=1),
        )
        self.assertEqual(result["status"], "complete")
        with conn:
            capture_ids = live_flow_evaluator_repo.list_evaluable_captures(conn)
        self.assertEqual(capture_ids, [])

    def test_running_capture_remains_eligible(self):
        conn = FakeConnection(capture_status="running", states=initial_state())
        with conn:
            capture_ids = live_flow_evaluator_repo.list_evaluable_captures(conn)
        self.assertEqual(capture_ids, ["capture-live"])

    def test_idle_flow_is_scored_once_after_more_than_120_seconds(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            packets=[],
            states=initial_state(2, active),
        )
        with patch(
            "app.services.intrusion_ml.score_finalized_flows",
            return_value={"items": [{"flow_id": "scored"}]},
        ) as score:
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=121, milliseconds=1),
            )
            again = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=122),
            )

        self.assertEqual(result["scored_flows"], 1)
        self.assertEqual(again["scored_flows"], 0)
        score.assert_called_once()


class Module5EvaluatorPersistenceTests(unittest.TestCase):
    def test_active_flow_limit_setting_must_be_positive(self):
        with self.assertRaises(ValueError):
            Settings(MODULE5_MAX_ACTIVE_FLOWS_PER_CAPTURE=0)

    def test_missing_cursor_initializes_at_per_capture_live_max_without_backfill(self):
        conn = FakeConnection(packets=[
            packet(9, START),
            packet(12, START + timedelta(seconds=1), capture_source="historical_import"),
        ])
        result = live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=2),
        )

        self.assertEqual(result["status"], "initialized")
        # Per-capture live max is 9; the historical packet (12) is excluded.
        self.assertEqual(
            conn.committed["states"]["capture-live"]["last_packet_id"],
            9,
        )
        self.assertFalse(any("SELECT id, packet_timestamp" in q for q in conn.queries))

    def test_only_new_live_packets_advance_cursor_and_enter_flow_state(self):
        conn = FakeConnection(
            packets=[
                packet(1, START),
                packet(2, START + timedelta(seconds=1), capture_source="historical_import"),
                packet(3, START + timedelta(seconds=2)),
            ],
            states=initial_state(1),
        )
        result = live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=3),
        )

        self.assertEqual(result["last_packet_id"], 3)
        saved = conn.committed["states"]["capture-live"]["active_flow_state"]
        self.assertEqual(saved[0]["forward_packets"], 1)
        packet_query = next(q for q in conn.queries if "FROM public.network_packets" in q)
        self.assertIn("capture_source = 'live_capture'", packet_query)
        self.assertIn("id > %s", packet_query)

    def test_large_backlog_is_processed_in_bounded_polling_batches(self):
        packets = [
            packet(index, START + timedelta(seconds=index))
            for index in range(1, 11)
        ]
        conn = FakeConnection(packets=packets, states=initial_state())
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_EVALUATOR_PACKET_BATCH_SIZE",
            3,
        ):
            results = [
                live_flow_evaluator_repo.evaluate_capture(
                    conn,
                    "capture-live",
                    now=START + timedelta(seconds=10),
                )
                for _ in range(4)
            ]

        self.assertEqual(
            [result["last_packet_id"] for result in results],
            [3, 6, 9, 10],
        )
        self.assertEqual(
            conn.committed["states"]["capture-live"]["active_flow_state"][0]["packet_count"],
            10,
        )
        packet_queries = [
            query for query in conn.queries
            if (
                "FROM public.network_packets" in query
                and "SELECT EXISTS" not in query
                and "SELECT MIN(packet_timestamp)" not in query
            )
        ]
        self.assertTrue(all("LIMIT %s" in query for query in packet_queries))

    def test_active_flow_limit_is_enforced_for_the_total_persisted_state(self):
        conn = FakeConnection(
            packets=[
                unique_flow_packet(index, START + timedelta(seconds=index))
                for index in range(1, 6)
            ],
            states=initial_state(),
        )
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            2,
        ):
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=10),
            )

        persisted = conn.committed["states"]["capture-live"]
        self.assertEqual(result["status"], "backpressure")
        self.assertEqual(result["last_packet_id"], 2)
        self.assertEqual(persisted["last_packet_id"], 2)
        self.assertEqual(len(persisted["active_flow_state"]), 2)

    def test_existing_flow_can_be_updated_at_full_capacity(self):
        conn = FakeConnection(
            packets=[packet(1, START), packet(2, START + timedelta(seconds=1))],
            states=initial_state(),
        )
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            1,
        ):
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=2),
            )

        saved = conn.committed["states"]["capture-live"]
        self.assertEqual(result["last_packet_id"], 2)
        self.assertEqual(len(saved["active_flow_state"]), 1)
        self.assertEqual(saved["active_flow_state"][0]["packet_count"], 2)

    def test_backpressure_does_not_advance_cursor_past_blocked_packet(self):
        conn = FakeConnection(
            packets=[
                unique_flow_packet(1, START),
                unique_flow_packet(2, START + timedelta(seconds=50)),
            ],
            states=initial_state(),
        )
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            1,
        ):
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=1),
            )

        self.assertEqual(result["last_packet_id"], 1)
        self.assertEqual(conn.committed["states"]["capture-live"]["last_packet_id"], 1)
        self.assertIsNone(
            conn.committed["states"]["capture-live"]["event_time_watermark"]
        )
        self.assertEqual(
            conn.committed["states"]["capture-live"]["active_flow_state"][0]["packet_count"],
            1,
        )

    def test_persisted_over_limit_state_errors_without_deleting_flows(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            unique_flow_packet(1, START),
            unique_flow_packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            packets=[],
            states=initial_state(2, active),
        )
        original_state = copy.deepcopy(conn.committed["states"]["capture-live"])

        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            1,
        ):
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=200),
            )

        self.assertEqual(result["status"], "capacity_error")
        self.assertEqual(result["active_flows"], 2)
        self.assertEqual(conn.committed["states"]["capture-live"], original_state)
        self.assertFalse(any("SELECT id, packet_timestamp" in q for q in conn.queries))
        self.assertFalse(any("UPDATE alert_evaluator_state" in q for q in conn.queries))

    def test_over_limit_state_recovers_only_after_limit_is_raised(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            unique_flow_packet(1, START),
            unique_flow_packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            packets=[],
            states=initial_state(2, active),
        )
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            1,
        ):
            capacity_error = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=500),
            )

        conn.committed["packets"].append(
            unique_flow_packet(3, START + timedelta(seconds=600))
        )
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            3,
        ):
            recovered = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=600),
            )

        self.assertEqual(capacity_error["status"], "capacity_error")
        self.assertEqual(recovered["last_packet_id"], 3)
        self.assertEqual(
            len(conn.committed["states"]["capture-live"]["active_flow_state"]),
            1,
        )

    def test_idle_finalization_frees_capacity_after_backlog_is_empty(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            packets=[],
            states=initial_state(2, active),
        )
        with (
            patch.object(
                live_flow_evaluator_repo,
                "MAX_ACTIVE_FLOWS_PER_CAPTURE",
                1,
            ),
            patch(
                "app.services.intrusion_ml.score_finalized_flows",
                return_value={"items": [{"flow_id": "finalized"}]},
            ) as score,
        ):
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=122, milliseconds=1),
            )
            conn.committed["packets"].append(
                unique_flow_packet(3, START + timedelta(seconds=200))
            )
            retried = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=200),
            )

        self.assertEqual(result["last_packet_id"], 2)
        self.assertEqual(result["scored_flows"], 1)
        self.assertEqual(
            conn.committed["states"]["capture-live"]["event_time_watermark"],
            START + timedelta(seconds=121),
        )
        self.assertEqual(
            len(conn.committed["states"]["capture-live"]["active_flow_state"]),
            1,
        )
        self.assertEqual(retried["last_packet_id"], 3)
        score.assert_called_once()

    def test_capacity_finalization_preserves_fetched_packets_after_watermark(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            packets=[unique_flow_packet(3, START + timedelta(seconds=200))],
            states=initial_state(2, active),
        )
        with (
            patch.object(
                live_flow_evaluator_repo,
                "MAX_ACTIVE_FLOWS_PER_CAPTURE",
                1,
            ),
            patch(
                "app.services.intrusion_ml.score_finalized_flows",
                return_value={"items": [{"flow_id": "finalized"}]},
            ) as score,
        ):
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=200),
            )

        saved = conn.committed["states"]["capture-live"]
        self.assertEqual(result["last_packet_id"], 3)
        self.assertEqual(result["late_packets"], 0)
        self.assertEqual(result["scored_flows"], 1)
        self.assertEqual(saved["event_time_watermark"], START + timedelta(seconds=121))
        self.assertEqual(len(saved["active_flow_state"]), 1)
        self.assertEqual(saved["active_flow_state"][0]["source_port"], 10_003)
        score.assert_called_once()

    def test_unfetched_interleaved_packet_prevents_unsafe_watermark_advance(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            packets=[
                unique_flow_packet(3, START + timedelta(seconds=200)),
                unique_flow_packet(4, START + timedelta(seconds=100)),
            ],
            states=initial_state(2, active),
        )
        with (
            patch.object(
                live_flow_evaluator_repo,
                "MAX_ACTIVE_FLOWS_PER_CAPTURE",
                1,
            ),
            patch.object(
                live_flow_evaluator_repo,
                "MAX_EVALUATOR_PACKET_BATCH_SIZE",
                1,
            ),
        ):
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=500),
            )

        saved = conn.committed["states"]["capture-live"]
        self.assertEqual(result["status"], "backpressure")
        self.assertEqual(result["last_packet_id"], 2)
        self.assertEqual(result["late_packets"], 0)
        self.assertIsNone(saved["event_time_watermark"])
        self.assertEqual(len(saved["active_flow_state"]), 1)

    def test_retry_after_backpressure_processes_remaining_packets(self):
        conn = FakeConnection(
            packets=[
                unique_flow_packet(1, START),
                unique_flow_packet(2, START + timedelta(seconds=50)),
            ],
            states=initial_state(),
        )
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            1,
        ):
            blocked = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=1),
            )
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            2,
        ):
            retried = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=2),
            )

        self.assertEqual(blocked["status"], "backpressure")
        self.assertEqual(retried["last_packet_id"], 2)
        self.assertEqual(retried["status"], "processed")
        self.assertEqual(
            len(conn.committed["states"]["capture-live"]["active_flow_state"]),
            2,
        )
        self.assertIn(
            10_002,
            {
                flow["source_port"]
                for flow in conn.committed["states"]["capture-live"]["active_flow_state"]
            },
        )

    def test_active_flow_limit_is_preserved_across_evaluator_restart(self):
        packets = [
            unique_flow_packet(index, START + timedelta(seconds=index))
            for index in range(1, 4)
        ]
        first_conn = FakeConnection(packets=packets, states=initial_state())
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            2,
        ):
            first = live_flow_evaluator_repo.evaluate_capture(
                first_conn,
                "capture-live",
                now=START + timedelta(seconds=10),
            )
            restarted_conn = FakeConnection(
                packets=packets,
                states=first_conn.committed["states"],
            )
            after_restart = live_flow_evaluator_repo.evaluate_capture(
                restarted_conn,
                "capture-live",
                now=START + timedelta(seconds=10),
            )

        persisted = restarted_conn.committed["states"]["capture-live"]
        self.assertEqual(first["last_packet_id"], 2)
        self.assertEqual(after_restart["last_packet_id"], 2)
        self.assertEqual(len(persisted["active_flow_state"]), 2)

    def test_duplicate_poll_does_not_duplicate_active_flows_or_predictions(self):
        conn = FakeConnection(
            capture_status="stopped",
            packets=[packet(1, START), packet(2, START + timedelta(seconds=1))],
            states=initial_state(),
        )
        with patch(
            "app.services.intrusion_ml.score_finalized_flows",
            return_value={"items": [{"flow_id": "once"}]},
        ) as score:
            first = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=2),
            )
            second = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=3),
            )

        self.assertEqual(first["scored_flows"], 1)
        self.assertEqual(second["scored_flows"], 0)
        self.assertEqual(
            conn.committed["states"]["capture-live"]["last_packet_id"],
            2,
        )
        self.assertEqual(conn.committed["states"]["capture-live"]["active_flow_state"], [])
        score.assert_called_once()

    def test_large_unique_backlog_never_exceeds_active_flow_limit(self):
        packets = [
            unique_flow_packet(index, START + timedelta(seconds=index))
            for index in range(1, 101)
        ]
        conn = FakeConnection(packets=packets, states=initial_state())
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            3,
        ):
            first = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=20),
            )
            repeated = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=20),
            )

        saved = conn.committed["states"]["capture-live"]
        self.assertEqual(first["status"], "backpressure")
        self.assertEqual(repeated["status"], "backpressure")
        self.assertEqual(first["last_packet_id"], 3)
        self.assertEqual(repeated["last_packet_id"], 3)
        self.assertEqual(len(saved["active_flow_state"]), 3)
        self.assertIsNone(saved["event_time_watermark"])

    def test_stopped_capture_stays_blocked_without_rejecting_backlog_packets(self):
        conn = FakeConnection(
            capture_status="stopped",
            packets=[
                packet(1, START + timedelta(seconds=10)),
                unique_flow_packet(2, START + timedelta(seconds=5)),
                packet(
                    3,
                    START + timedelta(seconds=8),
                    source_ip="198.51.100.20",
                    destination_ip="192.0.2.10",
                    source_port=443,
                    destination_port=51000,
                ),
                unique_flow_packet(4, START + timedelta(seconds=12)),
                unique_flow_packet(5, START + timedelta(seconds=9)),
            ],
            states=initial_state(),
        )
        with patch.object(
            live_flow_evaluator_repo,
            "MAX_ACTIVE_FLOWS_PER_CAPTURE",
            2,
        ):
            blocked = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=500),
            )
            retried = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=600),
            )
        blocked_state = copy.deepcopy(conn.committed["states"]["capture-live"])
        with (
            patch.object(
                live_flow_evaluator_repo,
                "MAX_ACTIVE_FLOWS_PER_CAPTURE",
                4,
            ),
            patch(
                "app.services.intrusion_ml.score_finalized_flows",
                return_value={"items": [{"flow_id": "finalized"}]},
            ),
        ):
            recovered = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=601),
            )

        state = conn.committed["states"]["capture-live"]
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(retried["status"], "blocked")
        self.assertEqual(blocked["last_packet_id"], 3)
        self.assertEqual(retried["last_packet_id"], 3)
        self.assertEqual(recovered["status"], "complete")
        self.assertEqual(recovered["last_packet_id"], 5)
        self.assertEqual(blocked["late_packets"], 0)
        self.assertEqual(retried["late_packets"], 0)
        self.assertEqual(
            conn.committed["states"]["capture-live"]["active_flow_state"],
            [],
        )
        self.assertEqual(len(blocked_state["active_flow_state"]), 2)
        self.assertEqual(blocked_state["active_flow_state"][0]["packet_count"], 2)
        self.assertEqual(blocked_state["active_flow_state"][1]["packet_count"], 1)
        self.assertIsNone(blocked_state["event_time_watermark"])
        self.assertIsNone(blocked_state["finalized_at"])
        self.assertEqual(state["finalized_at"], "now")

    def test_stopped_capture_keeps_flows_open_until_last_backlog_batch(self):
        packets = [
            packet(index, START + timedelta(seconds=index))
            for index in range(1, 11)
        ]
        conn = FakeConnection(
            capture_status="stopped",
            packets=packets,
            states=initial_state(),
        )
        with (
            patch.object(
                live_flow_evaluator_repo,
                "MAX_EVALUATOR_PACKET_BATCH_SIZE",
                3,
            ),
            patch(
                "app.services.intrusion_ml.score_finalized_flows",
                return_value={"items": [{"flow_id": "flow"}]},
            ) as score,
        ):
            results = [
                live_flow_evaluator_repo.evaluate_capture(
                    conn,
                    "capture-live",
                    now=START + timedelta(seconds=11),
                )
                for _ in range(4)
            ]

        self.assertEqual(
            [result["last_packet_id"] for result in results],
            [3, 6, 9, 10],
        )
        score.assert_called_once()
        self.assertEqual(score.call_args.args[0][0]["packet_count"], 10)
        self.assertEqual(results[-1]["status"], "complete")

    def test_long_running_flow_state_uses_bounded_statistics(self):
        active = None
        for index in range(1, 1001):
            _, active, _ = intrusion_ml.aggregate_packet_flows(
                [packet(index, START + timedelta(seconds=index))],
                active_flow_state=active,
            )

        self.assertEqual(len(active), 1)
        self.assertNotIn("all_times", active[0])
        self.assertLessEqual(len(active[0]), 16)
        self.assertEqual(active[0]["packet_count"], 1000)
        flows, _, _ = intrusion_ml.aggregate_packet_flows(
            [],
            active_flow_state=active,
            finalize_all=True,
        )
        self.assertEqual(flows[0]["features"]["Flow IAT Mean"], 1_000_000)

    def test_flow_state_is_durable_across_evaluator_restarts(self):
        conn = FakeConnection(
            packets=[packet(1, START), packet(2, START + timedelta(seconds=1))],
            states=initial_state(),
        )
        first = live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=2),
        )
        restarted_conn = FakeConnection(
            packets=[packet(3, START + timedelta(seconds=2))],
            states=conn.committed["states"],
        )
        second = live_flow_evaluator_repo.evaluate_capture(
            restarted_conn,
            "capture-live",
            now=START + timedelta(seconds=3),
        )

        self.assertEqual(first["last_packet_id"], 2)
        self.assertEqual(second["last_packet_id"], 3)
        flow_state = restarted_conn.committed["states"]["capture-live"]["active_flow_state"][0]
        self.assertEqual(flow_state["forward_packets"], 3)

    def test_lock_contention_skips_duplicate_processing(self):
        conn = FakeConnection(
            packets=[packet(1, START)],
            states=initial_state(),
        )
        conn.lock_acquired = False

        result = live_flow_evaluator_repo.evaluate_capture(conn, "capture-live")

        self.assertEqual(result["status"], "locked")
        self.assertFalse(any("FROM public.network_packets" in q for q in conn.queries))

    def test_scoring_failure_rolls_back_cursor_and_retries_safely(self):
        conn = FakeConnection(
            capture_status="stopped",
            packets=[packet(1, START), packet(2, START + timedelta(seconds=1))],
            states=initial_state(),
        )
        with patch(
            "app.services.intrusion_ml.score_finalized_flows",
            side_effect=[RuntimeError("model unavailable"), {"items": [{"flow_id": "x"}]}],
        ):
            with self.assertRaisesRegex(RuntimeError, "model unavailable"):
                live_flow_evaluator_repo.evaluate_capture(
                    conn,
                    "capture-live",
                    now=START + timedelta(seconds=2),
                )
            self.assertEqual(conn.committed["states"]["capture-live"]["last_packet_id"], 0)
            result = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=2),
            )

        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["scored_flows"], 1)
        self.assertEqual(conn.committed["states"]["capture-live"]["last_packet_id"], 2)

    def test_state_update_failure_rolls_back_cursor_and_flow_state(self):
        conn = FakeConnection(
            packets=[packet(1, START)],
            states=initial_state(),
        )
        conn.fail_update_once = True
        with self.assertRaisesRegex(RuntimeError, "state update failed"):
            live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=1),
            )

        self.assertEqual(conn.committed["states"]["capture-live"]["last_packet_id"], 0)
        result = live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=1),
        )
        self.assertEqual(result["last_packet_id"], 1)
        self.assertEqual(
            conn.committed["states"]["capture-live"]["active_flow_state"][0]["forward_packets"],
            1,
        )

    def test_evaluator_never_touches_gates_or_operational_records(self):
        conn = FakeConnection(
            packets=[packet(1, START)],
            states=initial_state(),
        )
        live_flow_evaluator_repo.evaluate_capture(conn, "capture-live")
        self.assertFalse(any("module5_operational_gates" in q for q in conn.queries))
        for table in (
            "prediction_alerts",
            "incidents",
            "incident_investigation_notes",
            "notification_outbox",
        ):
            with self.subTest(table=table):
                self.assertFalse(any(table in query for query in conn.queries))

    def test_packet_at_finalized_flow_boundary_is_rejected(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            states=initial_state(2, active),
        )
        with patch(
            "app.services.intrusion_ml.score_finalized_flows",
            return_value={"items": [{"flow_id": "already-scored"}]},
        ) as score:
            finalized = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=121, microseconds=1),
            )
            conn.committed["packets"].append(
                packet(3, START + timedelta(seconds=121))
            )
            late = live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=122),
            )

        self.assertEqual(finalized["scored_flows"], 1)
        self.assertEqual(
            conn.committed["states"]["capture-live"]["event_time_watermark"],
            START + timedelta(seconds=121),
        )
        self.assertEqual(late["late_packets"], 1)
        self.assertEqual(late["scored_flows"], 0)
        self.assertEqual(
            conn.committed["states"]["capture-live"]["active_flow_state"],
            [],
        )
        score.assert_called_once()

    def test_packet_just_after_finalized_event_time_boundary_is_accepted(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            states=initial_state(2, active),
        )
        live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=121, microseconds=1),
        )
        conn.committed["packets"].append(
            packet(3, START + timedelta(seconds=121, microseconds=1))
        )

        result = live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=122),
        )

        self.assertEqual(result["late_packets"], 0)
        self.assertEqual(result["scored_flows"], 0)
        active = conn.committed["states"]["capture-live"]["active_flow_state"]
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["packet_count"], 1)

    def test_watermark_survives_evaluator_restart_and_rejects_late_packet(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        first_conn = FakeConnection(
            states=initial_state(2, active),
        )
        live_flow_evaluator_repo.evaluate_capture(
            first_conn,
            "capture-live",
            now=START + timedelta(seconds=121, microseconds=1),
        )
        restarted_conn = FakeConnection(
            packets=[packet(3, START + timedelta(seconds=120, microseconds=999999))],
            states=first_conn.committed["states"],
        )

        result = live_flow_evaluator_repo.evaluate_capture(
            restarted_conn,
            "capture-live",
            now=START + timedelta(seconds=122),
        )

        self.assertEqual(result["late_packets"], 1)
        self.assertEqual(result["scored_flows"], 0)
        self.assertEqual(
            restarted_conn.committed["states"]["capture-live"]["event_time_watermark"],
            START + timedelta(seconds=121),
        )

    def test_late_packet_retry_is_counted_once_and_advances_cursor_atomically(self):
        _, active, _ = intrusion_ml.aggregate_packet_flows([
            packet(1, START),
            packet(2, START + timedelta(seconds=1)),
        ])
        conn = FakeConnection(
            states=initial_state(2, active),
        )
        live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=121, microseconds=1),
        )
        conn.committed["packets"].append(
            packet(3, START + timedelta(seconds=121))
        )
        conn.fail_update_once = True

        with self.assertRaisesRegex(RuntimeError, "state update failed"):
            live_flow_evaluator_repo.evaluate_capture(
                conn,
                "capture-live",
                now=START + timedelta(seconds=122),
            )
        self.assertEqual(
            conn.committed["states"]["capture-live"]["last_packet_id"],
            2,
        )

        retried = live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=122),
        )
        repeated = live_flow_evaluator_repo.evaluate_capture(
            conn,
            "capture-live",
            now=START + timedelta(seconds=123),
        )

        self.assertEqual(retried["late_packets"], 1)
        self.assertEqual(repeated["late_packets"], 0)
        self.assertEqual(repeated["scored_flows"], 0)


class Module5EvaluatorShutdownTests(unittest.TestCase):
    def test_normal_shutdown_joins_worker_before_returning(self):
        evaluator = LiveFlowEvaluator()
        poll_started = threading.Event()

        def evaluate_once(_stop_event, _admission_lock):
            poll_started.set()
            return []

        with (
            patch(
                "app.services.live_flow_evaluator.settings.MODULE5_LIVE_EVALUATOR_ENABLED",
                True,
            ),
            patch(
                "app.services.live_flow_evaluator.evaluate_once",
                side_effect=evaluate_once,
            ) as evaluate,
        ):
            evaluator.start()
            self.assertTrue(poll_started.wait(timeout=2))
            evaluator.shutdown()

        self.assertIsNone(evaluator._thread)
        evaluate.assert_called_once()

    def test_shutdown_during_polling_does_not_admit_a_capture_batch(self):
        evaluator = LiveFlowEvaluator()
        polling_started = threading.Event()
        release_poll = threading.Event()
        shutdown_done = threading.Event()
        capture_evaluations = []

        def list_captures(_conn):
            polling_started.set()
            release_poll.wait()
            return ["capture-one"]

        with (
            patch(
                "app.services.live_flow_evaluator.settings.MODULE5_LIVE_EVALUATOR_ENABLED",
                True,
            ),
            patch(
                "app.services.live_flow_evaluator.database.get_connection",
                return_value=FakeConnection(),
            ),
            patch("app.services.live_flow_evaluator.database.put_connection"),
            patch(
                "app.services.live_flow_evaluator.live_flow_evaluator_repo."
                "list_evaluable_captures",
                side_effect=list_captures,
            ),
            patch(
                "app.services.live_flow_evaluator.live_flow_evaluator_repo."
                "evaluate_capture",
                side_effect=lambda _conn, capture_id: capture_evaluations.append(
                    capture_id
                ),
            ),
        ):
            evaluator.start()
            self.assertTrue(polling_started.wait(timeout=2))
            shutdown_thread = threading.Thread(
                target=lambda: (
                    evaluator.shutdown(),
                    shutdown_done.set(),
                )
            )
            shutdown_thread.start()
            try:
                self.assertFalse(shutdown_done.wait(timeout=0.05))
            finally:
                release_poll.set()
            self.assertTrue(shutdown_done.wait(timeout=2))
            shutdown_thread.join()

        self.assertIsNone(evaluator._thread)
        self.assertEqual(capture_evaluations, [])

    def test_shutdown_during_batch_finishes_only_the_admitted_capture(self):
        evaluator = LiveFlowEvaluator()
        batch_started = threading.Event()
        release_batch = threading.Event()
        shutdown_done = threading.Event()
        capture_evaluations = []

        def evaluate_capture(_conn, capture_id):
            capture_evaluations.append(capture_id)
            if capture_id == "capture-one":
                batch_started.set()
                release_batch.wait()
            return {"status": "processed", "scored_flows": 0}

        with (
            patch(
                "app.services.live_flow_evaluator.settings.MODULE5_LIVE_EVALUATOR_ENABLED",
                True,
            ),
            patch(
                "app.services.live_flow_evaluator.database.get_connection",
                return_value=FakeConnection(),
            ),
            patch("app.services.live_flow_evaluator.database.put_connection"),
            patch(
                "app.services.live_flow_evaluator.live_flow_evaluator_repo."
                "list_evaluable_captures",
                return_value=["capture-one", "capture-two"],
            ),
            patch(
                "app.services.live_flow_evaluator.live_flow_evaluator_repo."
                "evaluate_capture",
                side_effect=evaluate_capture,
            ),
        ):
            evaluator.start()
            self.assertTrue(batch_started.wait(timeout=2))
            shutdown_thread = threading.Thread(
                target=lambda: (
                    evaluator.shutdown(),
                    shutdown_done.set(),
                )
            )
            shutdown_thread.start()
            try:
                self.assertFalse(shutdown_done.wait(timeout=0.05))
            finally:
                release_batch.set()
            self.assertTrue(shutdown_done.wait(timeout=2))
            shutdown_thread.join()

        self.assertEqual(capture_evaluations, ["capture-one"])
        self.assertIsNone(evaluator._thread)

    def test_repeated_shutdown_calls_do_not_start_another_evaluation(self):
        evaluator = LiveFlowEvaluator()
        poll_started = threading.Event()

        def evaluate_once(_stop_event, _admission_lock):
            poll_started.set()
            return []

        with (
            patch(
                "app.services.live_flow_evaluator.settings.MODULE5_LIVE_EVALUATOR_ENABLED",
                True,
            ),
            patch(
                "app.services.live_flow_evaluator.evaluate_once",
                side_effect=evaluate_once,
            ) as evaluate,
        ):
            evaluator.start()
            self.assertTrue(poll_started.wait(timeout=2))
            evaluator.shutdown()
            evaluator.shutdown()

        evaluate.assert_called_once()
        self.assertIsNone(evaluator._thread)

    def test_application_closes_pool_after_evaluator_shutdown(self):
        from app.main import shutdown

        calls = []
        with (
            patch("app.main.capture_manager.shutdown", side_effect=lambda: calls.append("capture")),
            patch(
                "app.main.live_flow_evaluator.shutdown",
                side_effect=lambda: calls.append("evaluator"),
            ),
            patch("app.main.close_pool", side_effect=lambda: calls.append("pool")),
        ):
            shutdown()

        self.assertEqual(calls, ["capture", "evaluator", "pool"])


class Module5PerCaptureCursorTests(unittest.TestCase):
    def _state(self, cursor=0):
        return {
            "last_packet_id": cursor,
            "active_flow_state": [],
            "event_time_watermark": None,
            "finalized_at": None,
        }

    def _conn(self, packets, states):
        conn = FakeConnection(packets=packets, states=states)
        conn.committed["captures"]["capture-b"] = {"status": "running"}
        return conn

    def test_missing_state_uses_per_capture_max_not_global_max(self):
        conn = self._conn(
            packets=[
                packet(9, START),
                packet(
                    12,
                    START + timedelta(seconds=1),
                    capture_source="historical_import",
                ),
                packet(
                    15,
                    START + timedelta(seconds=2),
                    capture_id="capture-b",
                ),
            ],
            states={},
        )
        result_a = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-live", now=START + timedelta(seconds=3)
        )
        result_b = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-b", now=START + timedelta(seconds=3)
        )
        self.assertEqual(result_a["status"], "initialized")
        self.assertEqual(result_b["status"], "initialized")
        self.assertEqual(
            conn.committed["states"]["capture-live"]["last_packet_id"], 9
        )
        self.assertEqual(
            conn.committed["states"]["capture-b"]["last_packet_id"], 15
        )

    def test_interleaved_captures_advance_independently(self):
        conn = self._conn(
            packets=[
                packet(1, START),
                packet(2, START + timedelta(seconds=1), capture_id="capture-b"),
                packet(3, START + timedelta(seconds=2)),
                packet(4, START + timedelta(seconds=3), capture_id="capture-b"),
            ],
            states={
                "capture-live": self._state(),
                "capture-b": self._state(),
            },
        )
        result_a = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-live", now=START + timedelta(seconds=10)
        )
        result_b = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-b", now=START + timedelta(seconds=10)
        )
        self.assertEqual(result_a["last_packet_id"], 3)
        self.assertEqual(result_b["last_packet_id"], 4)

        # New packet ingested for capture A only (next global id 5).
        conn.committed["packets"].append(packet(5, START + timedelta(seconds=11)))
        result_a2 = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-live", now=START + timedelta(seconds=12)
        )
        result_b2 = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-b", now=START + timedelta(seconds=12)
        )
        self.assertEqual(result_a2["last_packet_id"], 5)
        self.assertEqual(result_b2["last_packet_id"], 4)
        self.assertEqual(
            conn.committed["states"]["capture-b"]["last_packet_id"], 4
        )

    def test_restart_does_not_reprocess_or_advance_without_new_packets(self):
        conn = self._conn(
            packets=[
                packet(1, START),
                packet(2, START + timedelta(seconds=1), capture_id="capture-b"),
                packet(3, START + timedelta(seconds=2)),
            ],
            states={
                "capture-live": self._state(),
                "capture-b": self._state(),
            },
        )
        first = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-live", now=START + timedelta(seconds=10)
        )
        self.assertEqual(first["last_packet_id"], 3)
        # Simulated evaluator restart: committed cursor/flow state persists.
        second = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-live", now=START + timedelta(seconds=20)
        )
        self.assertEqual(second["last_packet_id"], 3)
        self.assertEqual(second["scored_flows"], 0)
        self.assertEqual(conn.committed["prediction_alerts"], [])

    def test_empty_capture_initializes_cursor_to_zero(self):
        conn = self._conn(
            packets=[packet(7, START)],
            states={"capture-live": self._state(7)},
        )
        result = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-b", now=START + timedelta(seconds=10)
        )
        self.assertEqual(result["status"], "initialized")
        self.assertEqual(
            conn.committed["states"]["capture-b"]["last_packet_id"], 0
        )

    def test_empty_capture_with_preinitialized_state_is_processed_at_zero(
        self,
    ):
        # Real-PostgreSQL path (Scenario E regression): migration 012's
        # trigger creates the state row at capture creation, so an
        # empty capture already has cursor 0 before first evaluation.
        # evaluate_capture must take the processing path ("processed",
        # nothing scored, cursor unchanged) — "initialized" is only for
        # a missing state row (covered by the test above).
        conn = self._conn(
            packets=[packet(7, START)],
            states={"capture-b": self._state(0)},
        )
        result = live_flow_evaluator_repo.evaluate_capture(
            conn, "capture-b", now=START + timedelta(seconds=10)
        )
        self.assertEqual(result["status"], "processed")
        self.assertEqual(result["scored_flows"], 0)
        self.assertEqual(result["last_packet_id"], 0)
        self.assertEqual(
            conn.committed["states"]["capture-b"]["last_packet_id"], 0
        )

    def test_migration_012_function_and_cursor_correction(self):
        migration = (
            Path(__file__).resolve().parents[1]
            / "migrations"
            / "012_module5_per_capture_evaluator_cursor.sql"
        ).read_text(encoding="utf-8")
        self.assertIn("WHERE capture_id = NEW.id", migration)
        self.assertIn("capture_source = 'live_capture'", migration)
        self.assertIn(
            "state.last_packet_id > per_capture.per_capture_max", migration
        )


if __name__ == "__main__":
    unittest.main()
