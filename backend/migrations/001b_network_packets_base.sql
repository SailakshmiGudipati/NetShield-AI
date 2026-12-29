-- NetShield AI - Module 2: base packet storage table
-- Apply after 001_init.sql and before 002_packet_analysis.sql.
-- 002 alters public.network_packets, 004 adds capture_source, and
-- 008 indexes (capture_id, id); none of those migrations create the table.
--
-- Columns are exactly the pre-002 contract used by the backend:
-- every INSERT site (scripts/import_packets.py, services/capture_service.py)
-- supplies packet_timestamp, source_ip, destination_ip, source_port,
-- destination_port, protocol and packet_size, and reads rows by identity id.
-- Columns added later are intentionally omitted here: capture_id,
-- frame_number, protocol_confirmed, protocol_confidence, traffic_direction
-- and import_key (002), and capture_source (004) are added by those
-- migrations with IF NOT EXISTS guards.
--
-- IF NOT EXISTS preserves deployments where this table was created
-- outside the migration chain before this migration existed.

BEGIN;

CREATE TABLE IF NOT EXISTS public.network_packets (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    packet_timestamp TIMESTAMPTZ,
    source_ip        VARCHAR(45),
    destination_ip   VARCHAR(45),
    source_port      INTEGER,
    destination_port INTEGER,
    protocol         VARCHAR(50),
    packet_size      INTEGER
);

COMMIT;
