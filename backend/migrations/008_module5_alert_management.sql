-- NetShield AI - Module 5: Alert Management foundation
-- Additive only. Existing Module 1-4 tables and permission grants are unchanged.

BEGIN;

INSERT INTO permissions (permission_code, module, description) VALUES
    ('incidents.view', 'incidents', 'View Module 5 incidents'),
    ('incidents.manage', 'incidents', 'Manage Module 5 incidents and investigation notes')
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.permission_code IN ('incidents.view', 'incidents.manage')
WHERE r.role_name IN ('administrator', 'team_lead')
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS prediction_alerts (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    capture_id VARCHAR(64) NOT NULL
        REFERENCES network_capture_sessions(id) ON DELETE RESTRICT,
    flow_id VARCHAR(64) NOT NULL CHECK (length(btrim(flow_id)) > 0),
    model_version VARCHAR(160) NOT NULL CHECK (length(btrim(model_version)) > 0),
    capture_source VARCHAR(20) NOT NULL
        CHECK (capture_source = 'live_capture'),
    source_ip VARCHAR(45),
    destination_ip VARCHAR(45),
    source_port INTEGER CHECK (source_port BETWEEN 1 AND 65535),
    destination_port INTEGER CHECK (destination_port BETWEEN 1 AND 65535),
    protocol INTEGER CHECK (protocol BETWEEN 0 AND 255),
    attack_probability DOUBLE PRECISION NOT NULL
        CHECK (attack_probability BETWEEN 0 AND 1),
    risk_score NUMERIC(4, 2) NOT NULL
        CHECK (risk_score BETWEEN 0 AND 10),
    predicted_class VARCHAR(10) NOT NULL
        CHECK (predicted_class IN ('ATTACK', 'BENIGN')),
    priority VARCHAR(10) NOT NULL
        CHECK (priority IN ('Low', 'Medium', 'High')),
    priority_reason TEXT NOT NULL CHECK (length(btrim(priority_reason)) > 0),
    threshold_policy_version VARCHAR(160) NOT NULL
        CHECK (length(btrim(threshold_policy_version)) > 0),
    detected_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT prediction_alerts_capture_flow_unique UNIQUE (capture_id, flow_id)
);

CREATE INDEX IF NOT EXISTS idx_prediction_alerts_detected
    ON prediction_alerts (detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_prediction_alerts_priority_detected
    ON prediction_alerts (priority, detected_at DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id BIGINT NOT NULL UNIQUE
        REFERENCES prediction_alerts(id) ON DELETE RESTRICT,
    status VARCHAR(20) NOT NULL DEFAULT 'Open'
        CHECK (status IN ('Open', 'In Progress', 'Closed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at TIMESTAMPTZ,
    CONSTRAINT incidents_closed_at_consistent CHECK (
        (status = 'Closed' AND closed_at IS NOT NULL)
        OR (status <> 'Closed' AND closed_at IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_incidents_status_updated
    ON incidents (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS incident_investigation_notes (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL
        REFERENCES incidents(id) ON DELETE RESTRICT,
    author_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    note TEXT NOT NULL CHECK (length(btrim(note)) BETWEEN 1 AND 4000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_incident_notes_incident_created
    ON incident_investigation_notes (incident_id, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_preferences (
    user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    email_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    sms_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    mobile_phone_ciphertext BYTEA,
    mobile_phone_last_four CHAR(4)
        CHECK (mobile_phone_last_four IS NULL OR mobile_phone_last_four ~ '^[0-9]{4}$'),
    mobile_phone_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT notification_preferences_sms_requires_verified_phone CHECK (
        NOT sms_enabled
        OR (
            mobile_phone_ciphertext IS NOT NULL
            AND mobile_phone_last_four IS NOT NULL
            AND mobile_phone_verified_at IS NOT NULL
        )
    )
);

CREATE TABLE IF NOT EXISTS notification_outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id BIGINT NOT NULL
        REFERENCES prediction_alerts(id) ON DELETE RESTRICT,
    recipient_user_id BIGINT NOT NULL
        REFERENCES users(id) ON DELETE RESTRICT,
    channel VARCHAR(10) NOT NULL CHECK (channel IN ('email', 'sms')),
    status VARCHAR(24) NOT NULL DEFAULT 'queued'
        CHECK (status IN (
            'queued', 'sending', 'provider_accepted', 'delivered', 'failed', 'unknown'
        )),
    idempotency_key VARCHAR(200) NOT NULL UNIQUE
        CHECK (length(btrim(idempotency_key)) > 0),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    next_attempt_at TIMESTAMPTZ,
    last_attempt_at TIMESTAMPTZ,
    provider_message_id VARCHAR(255),
    failure_code VARCHAR(100),
    provider_accepted_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT notification_outbox_alert_user_channel_unique
        UNIQUE (alert_id, recipient_user_id, channel),
    CONSTRAINT notification_outbox_delivered_at_consistent CHECK (
        (status = 'delivered' AND delivered_at IS NOT NULL)
        OR (status <> 'delivered' AND delivered_at IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_notification_outbox_dispatch
    ON notification_outbox (status, next_attempt_at, created_at);
CREATE INDEX IF NOT EXISTS idx_notification_outbox_recipient_history
    ON notification_outbox (recipient_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS alert_evaluator_state (
    capture_id VARCHAR(64) PRIMARY KEY
        REFERENCES network_capture_sessions(id) ON DELETE CASCADE,
    last_packet_id BIGINT NOT NULL DEFAULT 0 CHECK (last_packet_id >= 0),
    active_flow_state JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(active_flow_state) = 'array'),
    event_time_watermark TIMESTAMPTZ,
    finalized_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_live_packets_capture_cursor
    ON public.network_packets (capture_id, id)
    WHERE capture_source = 'live_capture';

INSERT INTO alert_evaluator_state (capture_id, last_packet_id)
SELECT id, (SELECT COALESCE(MAX(id), 0) FROM public.network_packets)
FROM network_capture_sessions
ON CONFLICT (capture_id) DO NOTHING;

CREATE OR REPLACE FUNCTION initialize_alert_evaluator_state()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO alert_evaluator_state (capture_id, last_packet_id)
    VALUES (
        NEW.id,
        (SELECT COALESCE(MAX(id), 0) FROM public.network_packets)
    )
    ON CONFLICT (capture_id) DO NOTHING;
    RETURN NEW;
END;
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger
        WHERE tgname = 'network_capture_alert_evaluator_state'
          AND tgrelid = 'network_capture_sessions'::regclass
          AND NOT tgisinternal
    ) THEN
        CREATE TRIGGER network_capture_alert_evaluator_state
        AFTER INSERT ON network_capture_sessions
        FOR EACH ROW
        EXECUTE FUNCTION initialize_alert_evaluator_state();
    END IF;
END;
$$;

CREATE TABLE IF NOT EXISTS module5_operational_gates (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    model_validation_approved BOOLEAN NOT NULL DEFAULT FALSE,
    risk_threshold_approved BOOLEAN NOT NULL DEFAULT FALSE,
    operational_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT module5_enablement_requires_approvals CHECK (
        NOT operational_enabled
        OR (model_validation_approved AND risk_threshold_approved)
    )
);

INSERT INTO module5_operational_gates (
    id,
    model_validation_approved,
    risk_threshold_approved,
    operational_enabled
)
VALUES (1, FALSE, FALSE, FALSE)
ON CONFLICT (id) DO NOTHING;

COMMIT;
