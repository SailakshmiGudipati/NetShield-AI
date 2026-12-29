-- NetShield AI - Module 5: prediction evidence and prioritization state
-- Apply only after migration 008 has been reviewed and explicitly approved.

BEGIN;

ALTER TABLE prediction_alerts
    ALTER COLUMN priority DROP NOT NULL;

ALTER TABLE prediction_alerts
    DROP CONSTRAINT IF EXISTS prediction_alerts_priority_check;
ALTER TABLE prediction_alerts
    ADD CONSTRAINT prediction_alerts_priority_check
    CHECK (priority IS NULL OR priority IN ('Low', 'Medium', 'High'));

ALTER TABLE prediction_alerts
    DROP CONSTRAINT IF EXISTS prediction_alerts_capture_flow_unique;
ALTER TABLE prediction_alerts
    DROP CONSTRAINT IF EXISTS prediction_alerts_flow_model_policy_unique;
ALTER TABLE prediction_alerts
    ADD CONSTRAINT prediction_alerts_flow_model_policy_unique
    UNIQUE (capture_id, flow_id, model_version, threshold_policy_version);

ALTER TABLE prediction_alerts
    ADD COLUMN IF NOT EXISTS prediction_rationale TEXT;
UPDATE prediction_alerts
SET prediction_rationale =
    CASE
        WHEN length(btrim(priority_reason)) > 0
            THEN 'Migrated from Stage 1 priority reason: ' || priority_reason
        ELSE 'Legacy Stage 1 prediction alert; rationale was not recorded.'
    END
WHERE prediction_rationale IS NULL
   OR length(btrim(prediction_rationale)) = 0;
ALTER TABLE prediction_alerts
    ALTER COLUMN prediction_rationale SET NOT NULL;
ALTER TABLE prediction_alerts
    DROP CONSTRAINT IF EXISTS prediction_alerts_rationale_nonempty;
ALTER TABLE prediction_alerts
    ADD CONSTRAINT prediction_alerts_rationale_nonempty
    CHECK (length(btrim(prediction_rationale)) > 0);

ALTER TABLE prediction_alerts
    ADD COLUMN IF NOT EXISTS prioritization_status VARCHAR(40);
UPDATE prediction_alerts
SET prioritization_status =
    CASE
        WHEN priority IS NULL THEN 'PENDING_THRESHOLD_APPROVAL'
        ELSE 'PRIORITIZED'
    END
WHERE prioritization_status IS NULL;
ALTER TABLE prediction_alerts
    ALTER COLUMN prioritization_status
    SET DEFAULT 'PENDING_THRESHOLD_APPROVAL';
ALTER TABLE prediction_alerts
    ALTER COLUMN prioritization_status SET NOT NULL;
ALTER TABLE prediction_alerts
    DROP CONSTRAINT IF EXISTS prediction_alerts_prioritization_status_check;
ALTER TABLE prediction_alerts
    ADD CONSTRAINT prediction_alerts_prioritization_status_check
    CHECK (prioritization_status IN (
        'PENDING_THRESHOLD_APPROVAL',
        'PRIORITIZED'
    ));

ALTER TABLE prediction_alerts
    ADD COLUMN IF NOT EXISTS alert_mode VARCHAR(20);
UPDATE prediction_alerts
SET alert_mode = 'prediction_only'
WHERE alert_mode IS NULL;
ALTER TABLE prediction_alerts
    ALTER COLUMN alert_mode SET DEFAULT 'prediction_only';
ALTER TABLE prediction_alerts
    ALTER COLUMN alert_mode SET NOT NULL;
ALTER TABLE prediction_alerts
    DROP CONSTRAINT IF EXISTS prediction_alerts_alert_mode_check;
ALTER TABLE prediction_alerts
    ADD CONSTRAINT prediction_alerts_alert_mode_check
    CHECK (alert_mode IN ('prediction_only', 'operational'));

ALTER TABLE prediction_alerts
    DROP CONSTRAINT IF EXISTS prediction_alerts_priority_state_consistent;
ALTER TABLE prediction_alerts
    ADD CONSTRAINT prediction_alerts_priority_state_consistent
    CHECK (
        (prioritization_status = 'PENDING_THRESHOLD_APPROVAL' AND priority IS NULL)
        OR (prioritization_status = 'PRIORITIZED' AND priority IS NOT NULL)
    );

ALTER TABLE prediction_alerts
    DROP CONSTRAINT IF EXISTS prediction_alerts_operational_priority_required;
ALTER TABLE prediction_alerts
    ADD CONSTRAINT prediction_alerts_operational_priority_required
    CHECK (alert_mode <> 'operational' OR priority IS NOT NULL);

COMMIT;
