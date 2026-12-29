-- NetShield AI - Module 5: per-capture evaluator cursor correction
-- Apply after 011_module5_notifications.sql.
--
-- Migration 008 initialized alert_evaluator_state.last_packet_id from the
-- GLOBAL max packet id across all captures (both in its backfill and in
-- the initialize_alert_evaluator_state trigger function). One capture's
-- packets could therefore inflate another capture's processing cursor.
-- This migration:
--   1. Replaces the trigger function so each new capture starts from its
--      OWN max live-capture packet id (0 when it has no packets yet).
--   2. Lowers only inflated existing cursors: where a capture's cursor is
--      greater than its own max live packet id, no packets for that
--      capture exist in between, so moving the cursor down to the
--      per-capture max cannot reprocess any packet. Cursors that are at
--      or behind their capture's max are valid backlog positions and are
--      preserved unchanged.

BEGIN;

CREATE OR REPLACE FUNCTION initialize_alert_evaluator_state()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO alert_evaluator_state (capture_id, last_packet_id)
    VALUES (
        NEW.id,
        (
            SELECT COALESCE(MAX(id), 0)
            FROM public.network_packets
            WHERE capture_id = NEW.id
              AND capture_source = 'live_capture'
        )
    )
    ON CONFLICT (capture_id) DO NOTHING;
    RETURN NEW;
END;
$$;

UPDATE alert_evaluator_state AS state
SET last_packet_id = per_capture.per_capture_max,
    updated_at = now()
FROM (
    SELECT capture_id, COALESCE(MAX(id), 0) AS per_capture_max
    FROM public.network_packets
    WHERE capture_source = 'live_capture'
    GROUP BY capture_id
) AS per_capture
WHERE per_capture.capture_id = state.capture_id
  AND state.last_packet_id > per_capture.per_capture_max;

UPDATE alert_evaluator_state AS state
SET last_packet_id = 0,
    updated_at = now()
WHERE state.last_packet_id > 0
  AND NOT EXISTS (
      SELECT 1
      FROM public.network_packets AS packet
      WHERE packet.capture_id = state.capture_id
        AND packet.capture_source = 'live_capture'
  );

COMMIT;
