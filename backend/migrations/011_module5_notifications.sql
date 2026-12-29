-- NetShield AI - Module 5: Stage 5 notification history support
-- Apply after migrations 008, 009, and 010 have been reviewed and approved.

BEGIN;

ALTER TABLE notification_outbox
    ADD COLUMN IF NOT EXISTS incident_id BIGINT
        REFERENCES incidents(id) ON DELETE RESTRICT;
ALTER TABLE notification_outbox
    ADD COLUMN IF NOT EXISTS failure_reason TEXT;
ALTER TABLE notification_outbox
    ALTER COLUMN alert_id DROP NOT NULL;

UPDATE notification_outbox
SET failure_reason = CASE
    WHEN failure_code IS NOT NULL
        THEN 'Delivery failed: ' || failure_code
    ELSE 'Delivery failed; the original failure reason was not recorded.'
END
WHERE status = 'failed'
  AND (failure_reason IS NULL OR length(btrim(failure_reason)) = 0);

UPDATE notification_outbox
SET provider_accepted_at = COALESCE(
    provider_accepted_at,
    delivered_at,
    last_attempt_at,
    updated_at,
    created_at
)
WHERE status IN ('provider_accepted', 'delivered')
  AND provider_accepted_at IS NULL;

ALTER TABLE notification_outbox
    DROP CONSTRAINT IF EXISTS notification_outbox_exactly_one_event;
ALTER TABLE notification_outbox
    ADD CONSTRAINT notification_outbox_exactly_one_event
    CHECK ((alert_id IS NOT NULL) <> (incident_id IS NOT NULL));

ALTER TABLE notification_outbox
    DROP CONSTRAINT IF EXISTS notification_outbox_failure_reason_nonempty;
ALTER TABLE notification_outbox
    ADD CONSTRAINT notification_outbox_failure_reason_nonempty
    CHECK (failure_reason IS NULL OR length(btrim(failure_reason)) > 0);

ALTER TABLE notification_outbox
    DROP CONSTRAINT IF EXISTS notification_outbox_failed_reason_required;
ALTER TABLE notification_outbox
    ADD CONSTRAINT notification_outbox_failed_reason_required
    CHECK (status <> 'failed' OR failure_reason IS NOT NULL);

ALTER TABLE notification_outbox
    DROP CONSTRAINT IF EXISTS notification_outbox_acceptance_timestamp_consistent;
ALTER TABLE notification_outbox
    ADD CONSTRAINT notification_outbox_acceptance_timestamp_consistent
    CHECK (
        status NOT IN ('provider_accepted', 'delivered')
        OR provider_accepted_at IS NOT NULL
    );

CREATE UNIQUE INDEX IF NOT EXISTS idx_notification_outbox_incident_user_channel
    ON notification_outbox (incident_id, recipient_user_id, channel)
    WHERE incident_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_notification_outbox_incident_created
    ON notification_outbox (incident_id, created_at DESC)
    WHERE incident_id IS NOT NULL;

COMMIT;
