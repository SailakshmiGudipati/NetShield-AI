# Module 5 — Alert Management

Stages 1 and 2 add the additive database schema, backend foundation, and an
incremental Module 4 live-flow evaluator. Stage 3 persists prediction-only
evidence from that evaluator and displays it alongside, but separately from,
deterministic network alerts. The evaluator's separate
`MODULE5_LIVE_EVALUATOR_ENABLED` setting defaults to false. It must remain off
until migrations 008 and 009 are applied to the intended environment and
evaluator operation is explicitly approved.

The migration is `migrations/008_module5_alert_management.sql`. It is not
applied automatically. Apply it only after the migration has been reviewed and
explicitly approved. Migration
`migrations/009_module5_prediction_alerts.sql` extends the alert evidence
schema and must be reviewed and applied after 008. Neither migration is
applied automatically. Migrations 010 and 011 likewise extend 008's tables
and must be applied after it, in order (see the migration execution order in
the top-level README). Migration 008 also depends on the packet schema chain:
`migrations/001b_network_packets_base.sql` creates `public.network_packets`
(applied after 001 and before 002), 002 adds its capture/import columns, and
004 adds `capture_source` — 008 indexes `(capture_id, id)` on that table.
Migrations are tracked in the `schema_migrations` table (version, filename,
SHA-256 checksum, applied_at) and are applied only via the explicit runner,
`python scripts/migrate.py apply --expect-database <database-name>` (see the top-level README for `status`,
`verify`, and the `baseline <version>` adoption command for databases that
pre-date tracking). Each migration and its tracking row commit atomically;
a modified applied migration file is detected by checksum and refused.
Concurrent runners are serialized by the runner's transaction-scoped
advisory lock, which is acquired before each migration **and** before the
`schema_migrations` tracking table is created/checked — lock-first
tracking-table initialization prevents two simultaneous starters from
racing in the catalog when creating the tracking table on a fresh
database.
Application startup never runs migrations — it verifies tracking/checksums
and refuses to start (including the live-flow evaluator) when the schema is
incomplete, and `/health` reports 503 until verification passes.

Step 2E prepared (but **not yet executed** against a real PostgreSQL
server) an opt-in integration harness,
`backend/tests/test_postgres_migration_integration.py`, covering fresh
apply/idempotency, rollback atomicity, structural-drift refusal, baseline
adoption on a second disposable database, per-capture evaluator cursors,
and concurrent runners. It runs only against the allowlisted disposable
databases `netshield_migration_test` /
`netshield_migration_test_base` with
`NETSHIELD_RUN_POSTGRES_TESTS=1` and
`NETSHIELD_TEST_DATABASE_NAME=netshield_migration_test`; in the normal
suite its database scenarios are skipped. See the Step 2E section in the
top-level README for the planned execution commands and preconditions.
Until that execution happens, all Module 5 migration behavior remains
proven only by the mocked/static tests.

When enabled, the evaluator polls running captures and stopped or failed
captures not yet finalized. It fetches at most 5,000 `network_packets` rows per
capture and poll, restricted to that capture, `capture_source = 'live_capture'`,
and `id > last_packet_id`. The packet cursor and incomplete Module 4 flow state
are saved in the same transaction. Stopped captures are marked finalized only
after all queued packet batches have been processed. Each capture cursor is
independent: when a session is registered (or a missing state row is created
by the evaluator), the cursor starts at that capture's own maximum
live-capture packet ID (migration 012 corrected the original global-maximum
initialization from 008 and lowered any cursor inflated by it, without
reprocessing packets), so packets already in the database are not backfilled
and one capture's packets never advance another capture's cursor. A
PostgreSQL transaction-scoped advisory lock prevents concurrent evaluators
from processing a capture simultaneously.

The total persisted active-flow state is capped at 10,000 flow entries per
capture by default. Configure a different positive limit with
`MODULE5_MAX_ACTIVE_FLOWS_PER_CAPTURE`; the value is read when the backend
starts. The limit counts distinct active flow intervals in the persisted
collection, including separate intervals for the same endpoint tuple.

On restoration, the evaluator validates and counts the persisted active-flow
entries before fetching packets. If the count is already above the configured
limit, it returns `capacity_error` without updating the cursor, watermark, or
flow state, even if some entries are idle. Recovery requires an explicit
configuration/recovery decision; active flows are not silently removed.

At the limit, packets that update or merge existing flow state may still be
processed. A packet that would create a new flow stops evaluation at that
packet. Only the safely processed packet-ID prefix and matching flow state are
committed; the blocked packet remains in the backlog for retry. Capacity-driven
finalization does not advance the watermark past queued, eligible packet
timestamps. The evaluator considers the earliest eligible event timestamp in
the remaining fetched batch and packet backlog before finalizing idle flows,
and late-packet checks within a batch use the watermark that existed when that
batch was read. Thus a watermark update cannot make another already-fetched
packet late during that same batch.

Normal idle finalization still requires more than 120 seconds of event-time
idleness; stopped captures can finalize all flows only after their backlog is
drained. If a stopped capture reaches capacity and cannot safely process the
next packet, the evaluator returns and logs `blocked`, preserves the cursor,
watermark, and active flows, and requires an explicit recovery decision. No
separate blocked-state database marker is written. Such a capture may remain
blocked indefinitely when the backlog requires more simultaneous flow state
than the configured limit; this fail-closed behavior preserves packet and flow
integrity rather than discarding backlog data.

Flow grouping, feature extraction, flow IDs, idle timeout, and model scoring
reuse Module 4. Incomplete flows survive polling and worker restarts; finalized
flows are scored only after more than 120 seconds idle or when a capture stops.
The durable state stores packet counts and chronological bounds; mean
inter-arrival time is calculated from the exact timestamp span and packet
count, avoiding retention of every packet timestamp. Completed captures are
marked in evaluator state and no longer polled. Shutdown waits for an active
capture batch to finish before the database pool is closed; after shutdown is
signaled, no further capture batch is admitted.

The evaluator uses a conservative, per-capture event-time watermark to avoid
revising a flow that has already been scored. When a flow is finalized, the
watermark advances to the greatest finalized `last_seen` plus the 120-second
idle timeout. A subsequently fetched packet with `packet_timestamp` at or
before that watermark is treated as too late: it is not added to a flow or
scored, and the evaluator logs the rejected count. The packet cursor and
watermark are advanced in the same transaction, so retrying does not process
the packet again. The watermark is a single persisted timestamp per capture,
so its storage is bounded and it survives worker restarts.

This policy is intentionally conservative and capture-wide: an unrelated
packet whose event timestamp is at or before the watermark is also rejected.
Packets strictly after it are eligible for normal flow aggregation. Batch and
incremental aggregation are equivalent only while packets are accepted before
their flow is finalized; late packets are not merged into or used to revise an
already-scored flow.
For each newly finalized, eligible live-capture flow, Stage 3 persists the
actual Module 4 scoring result to `prediction_alerts` in the same transaction
as the evaluator cursor, flow state, and watermark. Historical imports and
backfilled packet rows are excluded. Rows are deduplicated by capture, flow,
model version, and threshold-policy version. A retry or restart therefore
cannot duplicate evidence, and a persistence failure rolls back the packet
progress and prediction rows together.

Prediction records are explicitly labeled as estimates, not confirmed
threats. While risk thresholds are unapproved, `priority` is NULL and
`prioritization_status` is `PENDING_THRESHOLD_APPROVAL`; no Low, Medium, or
High category is assigned. An approved threshold policy is identified by a
stable hash of its reviewed threshold values. Until then, the stored policy
identity is the `pending-threshold-approval` sentinel, not a threshold
configuration. Records remain
`prediction_only` unless all three persisted gates are true—model validation
approval, risk-threshold approval, and explicit operational approval—and the
Module 4 result contains a reviewed policy and priority. A
missing, incomplete, or unavailable gate state aborts the evaluator
transaction, so it cannot persist partial evidence or activate an alert.
Stage 3 does not create incidents or notification records and does not dispatch
notifications. Module 4 scores remain benchmark estimates and are not
verified real-world threats.
The evaluator requires Module 4's model bundle to score finalized flows. If
the bundle is unavailable or scoring fails, the transaction rolls back without
advancing the cursor or discarding flow state; the worker retries on a later
poll.

`GET /api/v1/alert-management/status` reports the persisted operational gates.
Model validation approval, risk-threshold approval, and explicit operational
enablement all default to false. Alert generation is considered enabled only
when all three are true. A valid disabled state has `state: "available"` and
false gate values. Missing gate configuration, a missing or incomplete gate
row, or a database retrieval failure reports `state: "unavailable"`, false gate
values, and a reason; none enables operational alert activation. Known,
disabled gates permit prediction-only evidence; unavailable gates cause the
evaluator to roll back. Stage 3 does not provide a way to enable the gates.
`GET /api/v1/alert-management/prediction-alerts` lists the prediction evidence
and gate status on the existing Alert Management view. Module 2 deterministic
network alerts remain separate and unchanged.

Incident statuses are exactly `Open`, `In Progress`, and `Closed`.
Investigation notes are separate records and do not change incident status.
Incident access is reserved for Administrators and Team Leads; Security
Analysts are denied even if an incident permission is accidentally assigned.

Email/SMS delivery is not implemented. Existing Modules 1–4 schemas, APIs,
permissions, scoring, and feature extraction are unchanged. Migration 008 adds
the Module 5 foundation; migration 009 adds the prediction-only classification,
pending-prioritization, rationale, and deduplication fields.

Stage 4 adds incident management in
`migrations/010_module5_incident_management.sql`, which must be reviewed and
applied after 008 and 009. It adds incident reason and purpose/context fields
and a status history table, while backfilling existing incidents before
enforcing non-empty required fields. Migration 010 is not applied
automatically. Since pre-migration status transitions were not recorded, the
backfill can capture only each legacy incident's current status, not its
earlier transition history.

Incident operations are available only to Administrators and Team Leads with
the incident-specific `incidents.view` or `incidents.manage` permission.
Security Analysts are denied even if those permissions are assigned. Every
incident operation checks the model-validation, risk-threshold, and explicit
operational approvals in the same transaction. The gate row is held with a
share lock until the operation completes; missing or unavailable gate state
fails closed. Incident creation is explicit and only accepts a live-capture
alert whose `alert_mode` is `operational`. Existing incidents are not
automatically created from prediction evidence.

Incident statuses are `Open`, `In Progress`, and `Closed`. Status changes are
recorded in `incident_status_history`; investigation notes remain separate
records. The existing Alert Management page provides incident creation,
status/history, and note workflows for authorized roles. Incident records are
investigation records associated with model evidence; they do not imply that a
benchmark estimate is a confirmed threat. Stage 4 does not add notification
dispatch.

Stage 5 adds migration
`migrations/011_module5_notifications.sql`, to be reviewed and applied after
008, 009, and 010. It extends the existing notification outbox to support an
incident event target and a failure reason while preserving existing alert
rows. An outbox row refers to exactly one alert or incident. The existing
per-alert recipient/channel uniqueness is retained, and incident events have
their own recipient/channel unique index.

`GET` and `PUT /api/v1/alert-management/notifications/preferences` access only
the authenticated user's preferences. `GET
/api/v1/alert-management/notifications/history` likewise returns only the
authenticated user's history; administrators do not receive cross-user access
through this API. Email and SMS choices are stored independently, so users can
choose either or both. Enabling SMS requires an already verified encrypted
mobile destination. This repository does not currently include phone-number
enrollment, verification, or decryption-key configuration, so the API does not
accept or expose full mobile numbers.

The shared notification engine queues preference-selected recipients for
newly persisted operational live-capture alerts and newly created incidents.
Both paths use the same gate-locked outbox engine and stable idempotency
identities. Prediction-only or historical alert evidence cannot enqueue
notifications. The outbox records `queued`, `provider_accepted`, `delivered`,
and `failed` distinctly; provider acceptance is not treated as delivery, and
failed entries require a non-empty failure reason.

No email provider or SMS gateway adapter or configuration is present in the
repository or example environment. Delivery is therefore disabled. Opted-in
notifications can remain accurately marked `queued`, but Stage 5 does not
dispatch them and does not claim delivery. Provider credentials and approved
provider integrations must be configured before delivery can be enabled.
Mobile numbers are SMS destinations only, not push-notification endpoints.
Operational outbox enqueueing is fail-closed unless all three operational
approval gates are available and true; the gate row is held with a share lock
for the transaction. Stage 5 does not send notifications for prediction-only
evidence.
