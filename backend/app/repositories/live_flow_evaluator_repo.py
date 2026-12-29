import logging
from datetime import datetime

from psycopg2.extras import Json

from app.config import settings
from app.repositories import alert_management_repo
from app.services import intrusion_ml

logger = logging.getLogger("netshield.live_flow_evaluator")
EVALUATOR_ADVISORY_LOCK_KEY = 5_013_705_001
MAX_EVALUATOR_PACKET_BATCH_SIZE = 5_000
MAX_ACTIVE_FLOWS_PER_CAPTURE = settings.MODULE5_MAX_ACTIVE_FLOWS_PER_CAPTURE


def list_evaluable_captures(conn):
    with conn.cursor() as cursor:
        cursor.execute(
            """
            SELECT s.id
            FROM network_capture_sessions AS s
            LEFT JOIN alert_evaluator_state AS e ON e.capture_id = s.id
            WHERE s.status = 'running'
               OR (
                   s.status IN ('stopped', 'failed')
                   AND e.finalized_at IS NULL
               )
            ORDER BY s.started_at, s.id
            """
        )
        return [row["id"] for row in cursor.fetchall()]


def evaluate_capture(conn, capture_id: str, now: datetime | None = None):
    now = now or datetime.now().astimezone()
    with conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT pg_try_advisory_xact_lock(%s) AS acquired",
                (EVALUATOR_ADVISORY_LOCK_KEY,),
            )
            lock_row = cursor.fetchone()
            if not lock_row["acquired"]:
                return {"status": "locked", "scored_flows": 0}

            cursor.execute(
                """
                SELECT status
                FROM network_capture_sessions
                WHERE id = %s
                FOR UPDATE
                """,
                (capture_id,),
            )
            capture = cursor.fetchone()
            if capture is None:
                return {"status": "missing_capture", "scored_flows": 0}

            cursor.execute(
                """
                SELECT last_packet_id, active_flow_state, finalized_at,
                       event_time_watermark
                FROM alert_evaluator_state
                WHERE capture_id = %s
                FOR UPDATE
                """,
                (capture_id,),
            )
            state = cursor.fetchone()
            if state is None:
                cursor.execute(
                    """
                    SELECT COALESCE(MAX(id), 0) AS max_packet_id
                    FROM public.network_packets
                    WHERE capture_id = %s
                      AND capture_source = 'live_capture'
                    """,
                    (capture_id,),
                )
                max_packet_id = cursor.fetchone()["max_packet_id"]
                cursor.execute(
                    """
                    INSERT INTO alert_evaluator_state
                        (capture_id, last_packet_id, active_flow_state)
                    VALUES (%s, %s, '[]'::jsonb)
                    ON CONFLICT (capture_id) DO NOTHING
                    """,
                    (capture_id, max_packet_id),
                )
                logger.warning(
                    "Initialized missing Module 5 evaluator cursor for capture %s",
                    capture_id,
                )
                return {"status": "initialized", "scored_flows": 0}

            active_flow_state = state["active_flow_state"] or []
            restored_active_flow_count = intrusion_ml._restored_active_flow_count(
                active_flow_state
            )
            if restored_active_flow_count > MAX_ACTIVE_FLOWS_PER_CAPTURE:
                logger.error(
                    "Capture %s has %s restored active flows, above the configured "
                    "limit of %s; state and cursor are unchanged",
                    capture_id,
                    restored_active_flow_count,
                    MAX_ACTIVE_FLOWS_PER_CAPTURE,
                )
                return {
                    "status": "capacity_error",
                    "reason": "persisted_active_flow_limit_exceeded",
                    "active_flows": restored_active_flow_count,
                    "max_active_flows": MAX_ACTIVE_FLOWS_PER_CAPTURE,
                    "scored_flows": 0,
                    "last_packet_id": state["last_packet_id"],
                }

            if state["finalized_at"] is not None:
                return {"status": "complete", "scored_flows": 0}

            event_time_watermark = state.get("event_time_watermark")
            if event_time_watermark is not None:
                event_time_watermark = intrusion_ml.parse_packet_timestamp(
                    event_time_watermark
                )
                if event_time_watermark is None:
                    raise ValueError(
                        "Persisted evaluator event-time watermark is invalid."
                    )

            cursor.execute(
                """
                SELECT id, packet_timestamp, source_ip, destination_ip,
                       source_port, destination_port, protocol, capture_id,
                       frame_number, capture_source
                FROM public.network_packets
                WHERE capture_id = %s
                  AND capture_source = 'live_capture'
                  AND id > %s
                ORDER BY id
                LIMIT %s
                """,
                (
                    capture_id,
                    state["last_packet_id"],
                    MAX_EVALUATOR_PACKET_BATCH_SIZE,
                ),
            )
            fetched_packet_rows = cursor.fetchall()
            future_packet_min_timestamp = None
            if len(fetched_packet_rows) == MAX_EVALUATOR_PACKET_BATCH_SIZE:
                cursor.execute(
                    """
                    SELECT MIN(packet_timestamp) AS earliest_pending_timestamp
                    FROM public.network_packets
                    WHERE capture_id = %s
                      AND capture_source = 'live_capture'
                      AND id > %s
                      AND (
                          %s::timestamptz IS NULL
                          OR packet_timestamp > %s::timestamptz
                      )
                    """,
                    (
                        capture_id,
                        fetched_packet_rows[-1]["id"],
                        event_time_watermark,
                        event_time_watermark,
                    ),
                )
                future_packet_min_timestamp = cursor.fetchone()[
                    "earliest_pending_timestamp"
                ]

            stopped = capture["status"] in {"stopped", "failed"}
            (
                finalized_flows,
                next_active_state,
                unsupported,
                late_packet_count,
                processed_packet_count,
                finalized_event_time_watermark,
            ) = intrusion_ml._aggregate_packet_flows_with_capacity(
                fetched_packet_rows,
                active_flow_state,
                max_active_flows=MAX_ACTIVE_FLOWS_PER_CAPTURE,
                idle_before=now,
                event_time_watermark=event_time_watermark,
                future_packet_min_timestamp=future_packet_min_timestamp,
            )
            new_cursor = (
                fetched_packet_rows[processed_packet_count - 1]["id"]
                if processed_packet_count
                else state["last_packet_id"]
            )
            next_event_time_watermark = event_time_watermark
            if finalized_event_time_watermark is not None:
                next_event_time_watermark = max(
                    event_time_watermark or finalized_event_time_watermark,
                    finalized_event_time_watermark,
                )

            capacity_backpressure = processed_packet_count < len(fetched_packet_rows)
            cursor.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM public.network_packets
                    WHERE capture_id = %s
                      AND capture_source = 'live_capture'
                      AND id > %s
                ) AS has_more
                """,
                (capture_id, new_cursor),
            )
            has_more_packets = cursor.fetchone()["has_more"]

            if not has_more_packets:
                (
                    tail_flows,
                    next_active_state,
                    tail_unsupported,
                    tail_watermark,
                ) = intrusion_ml.aggregate_packet_flows_with_watermark(
                    [],
                    active_flow_state=next_active_state,
                    idle_before=None if stopped else now,
                    finalize_all=stopped,
                )
                finalized_flows.extend(tail_flows)
                unsupported += tail_unsupported
                if tail_watermark is not None:
                    next_event_time_watermark = max(
                        next_event_time_watermark or tail_watermark,
                        tail_watermark,
                    )

            if late_packet_count:
                logger.warning(
                    "Rejected %s too-late packet(s) for capture %s at or "
                    "before the capture-wide event-time watermark",
                    late_packet_count,
                    capture_id,
                )

            if finalized_flows:
                scored = intrusion_ml.score_finalized_flows(finalized_flows)
                scored_count = len(scored["items"])
                if any(
                    item.get("capture_source") == "live_capture"
                    for item in scored["items"]
                ):
                    gate_state = alert_management_repo.get_operational_gates(conn)
                    prediction_alerts_created = (
                        alert_management_repo.persist_prediction_alerts(
                            cursor,
                            scored,
                            gate_state,
                        )
                    )
                else:
                    prediction_alerts_created = 0
            else:
                scored_count = 0
                prediction_alerts_created = 0

            finalized_capture = (
                stopped and not has_more_packets and not next_active_state
            )
            if capacity_backpressure and stopped:
                result_status = "blocked"
                logger.error(
                    "Stopped capture %s is blocked by the active-flow limit at "
                    "packet cursor %s; explicit recovery is required",
                    capture_id,
                    new_cursor,
                )
            elif capacity_backpressure:
                result_status = "backpressure"
            else:
                result_status = "complete" if finalized_capture else "processed"

            cursor.execute(
                """
                UPDATE alert_evaluator_state
                SET last_packet_id = %s,
                    active_flow_state = %s,
                    event_time_watermark = %s,
                    finalized_at = CASE WHEN %s THEN now() ELSE finalized_at END,
                    updated_at = now()
                WHERE capture_id = %s
                """,
                (
                    new_cursor,
                    Json(next_active_state),
                    next_event_time_watermark,
                    finalized_capture,
                    capture_id,
                ),
            )

            return {
                "status": result_status,
                "reason": "active_flow_capacity" if capacity_backpressure else None,
                "scored_flows": scored_count,
                "prediction_alerts_created": prediction_alerts_created,
                "unsupported_packets": unsupported,
                "late_packets": late_packet_count,
                "last_packet_id": new_cursor,
            }
