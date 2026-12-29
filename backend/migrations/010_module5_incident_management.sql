-- NetShield AI - Module 5: Stage 4 incident management
-- Apply after migrations 008 and 009 have been reviewed and approved.

BEGIN;

ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS reason TEXT;
ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS purpose TEXT;
ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS created_by BIGINT
        REFERENCES users(id) ON DELETE SET NULL;

UPDATE incidents i
SET reason = COALESCE(
        NULLIF(btrim(pa.prediction_rationale), ''),
        NULLIF(btrim(pa.priority_reason), ''),
        'Legacy incident created for investigation; original reason was not recorded.'
    )
FROM prediction_alerts pa
WHERE pa.id = i.alert_id
  AND (i.reason IS NULL OR length(btrim(i.reason)) = 0);

UPDATE incidents i
SET purpose = 'Legacy incident investigation for flow '
              || pa.flow_id || ' from capture ' || pa.capture_id || '.'
FROM prediction_alerts pa
WHERE pa.id = i.alert_id
  AND (i.purpose IS NULL OR length(btrim(i.purpose)) = 0);

ALTER TABLE incidents
    ALTER COLUMN reason SET NOT NULL;
ALTER TABLE incidents
    ALTER COLUMN purpose SET NOT NULL;
ALTER TABLE incidents
    DROP CONSTRAINT IF EXISTS incidents_reason_nonempty;
ALTER TABLE incidents
    ADD CONSTRAINT incidents_reason_nonempty
    CHECK (length(btrim(reason)) > 0);
ALTER TABLE incidents
    DROP CONSTRAINT IF EXISTS incidents_purpose_nonempty;
ALTER TABLE incidents
    ADD CONSTRAINT incidents_purpose_nonempty
    CHECK (length(btrim(purpose)) > 0);

CREATE TABLE IF NOT EXISTS incident_status_history (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL
        REFERENCES incidents(id) ON DELETE RESTRICT,
    previous_status VARCHAR(20)
        CHECK (previous_status IS NULL OR previous_status IN ('Open', 'In Progress', 'Closed')),
    new_status VARCHAR(20) NOT NULL
        CHECK (new_status IN ('Open', 'In Progress', 'Closed')),
    changed_by_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT incident_status_history_status_changed CHECK (
        previous_status IS NULL OR previous_status <> new_status
    )
);

CREATE INDEX IF NOT EXISTS idx_incident_status_history_incident_changed
    ON incident_status_history (incident_id, changed_at DESC, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_incident_status_history_initial_unique
    ON incident_status_history (incident_id)
    WHERE previous_status IS NULL;

INSERT INTO incident_status_history (
    incident_id, previous_status, new_status, changed_by_user_id, changed_at
)
SELECT i.id, NULL, i.status, i.created_by, i.updated_at
FROM incidents i
WHERE NOT EXISTS (
    SELECT 1
    FROM incident_status_history h
    WHERE h.incident_id = i.id
      AND h.previous_status IS NULL
);

COMMIT;
