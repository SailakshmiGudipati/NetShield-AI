# NetShield AI

AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform.

**Module 1 — User Management**: JWT authentication (access token in memory + HttpOnly refresh cookie), role-based access control (Administrator / Security Analyst / Team Lead), team management, and audit logging — React + FastAPI + PostgreSQL 18.

## Architecture

```
React SPA (:5173) ──/api proxy──▶ FastAPI (:8000) ──▶ PostgreSQL 18 (:5432)
   access token in memory          JWT verify + RBAC deps      netshield DB
   refresh token: HttpOnly cookie  bcrypt password hashing     pgAdmin 4 GUI
```

- **Backend**: `backend/` — FastAPI, layered `routers → services → repositories`, raw SQL via `psycopg2` connection pool.
- **Frontend**: `frontend/` — React 18 + Vite + TailwindCSS (SOC dark theme) + Recharts.
- **Database**: `backend/migrations/` — numbered SQL migrations (see execution order below), seed roles/permissions.

## Roles & Permissions

| Role | Access |
|---|---|
| `administrator` | Everything: users, roles/permissions, teams, audit logs, dashboards |
| `security_analyst` | Own dashboard, profile, view own teams (read-only) |
| `team_lead` | Dashboard, profile, manage teams they lead, team-scoped audit logs |

Permission enforcement is **backend-side** on every endpoint; the UI only hides/shows controls.

## Setup (Windows PowerShell)

### 1. Database

Create the database in pgAdmin 4 or psql:

```powershell
# Option A: pgAdmin Query Tool
CREATE DATABASE netshield;
```

```powershell
# Option B: psql (adjust user/port as needed)
psql -U postgres -c "CREATE DATABASE netshield;"
```

Apply/tracked migrations with the migration runner **from the `backend/` directory** (after step 2 below has created `.venv` and `.env`, since the runner uses the normal `DATABASE_*` configuration):

Migration execution order (deterministic; the runner enforces it):
`001_init.sql` → `001b_network_packets_base.sql` → `002_packet_analysis.sql` → `003_module2_permissions.sql` → `004_live_capture.sql` → `005_network_alerts.sql` → `006_security_clearance.sql` → `007_suspicious_activity_reports.sql` → `008_module5_alert_management.sql` → `009_module5_prediction_alerts.sql` → `010_module5_incident_management.sql` → `011_module5_notifications.sql` → `012_module5_per_capture_evaluator_cursor.sql`

```powershell
cd backend
.\.venv\Scripts\python.exe scripts\migrate.py status    # applied vs pending, first pending named
.\.venv\Scripts\python.exe scripts\migrate.py apply --expect-database netshield     # apply pending migrations in order (guard: name must match DATABASE_NAME)
.\.venv\Scripts\python.exe scripts\migrate.py verify    # all recorded + checksums match?
```

How tracking works:

- **Database safety guard:** schema-changing commands (`apply`, `baseline`) require `--expect-database <database-name>`. The name is compared with the resolved `DATABASE_NAME` **before any connection is opened**; on mismatch (or if the argument is omitted) the command aborts immediately, prints only the expected and resolved names (never credentials), and executes nothing. It never defaults to the development database — you must name the target explicitly every time. `status` and `verify` are read-only and need no guard. Safe disposable-test-database example (run with `DATABASE_NAME` pointed at the test database, e.g. via environment override):

    ```powershell
    .\.venv\Scripts\python.exe scripts\migrate.py apply --expect-database netshield_migration_test
    .\.venv\Scripts\python.exe scripts\migrate.py baseline 008 --expect-database netshield_migration_test
    ```

- Successful migrations are recorded in the `schema_migrations` table (`version`, `filename`, SHA-256 `checksum` of the file bytes, `applied_at`). The runner refuses to proceed if a recorded checksum differs from the current file (i.e. an applied migration file was modified), if a recorded migration's file is missing, or if migrations were recorded out of order.
- Each migration file runs in a single transaction together with its tracking row: the runner removes only the file's single standalone `BEGIN;`/`COMMIT;` wrapper lines (files without exactly that wrapper are refused) and executes the rest plus the tracking `INSERT` atomically. A failed migration is rolled back completely, nothing is recorded for it, and the runner stops — fix the cause and rerun `apply`. Concurrent runners are serialized with a PostgreSQL advisory lock per migration. The lock is also acquired **before** the `schema_migrations` table itself is created/checked, inside the same transaction that runs the `CREATE TABLE IF NOT EXISTS`: creating the tracking table concurrently without the lock can race in the catalog (`pg_type_typname_nsp_index` unique violation) even though the DDL says `IF NOT EXISTS`. With lock-first ordering, the second runner waits for the first runner's commit and then observes the existing table.
- **Application startup never runs migrations.** Startup only *verifies* that all migrations are recorded with matching checksums and fails fast with an actionable message (naming the first missing migration) otherwise; the Module 5 live-flow evaluator is not started. `/health` returns 503 `not_verified` until verification has passed, then 200.

Notes on ordering and dependencies:

- `001b_network_packets_base.sql` creates the base `public.network_packets` table. It must run after `001_init.sql` and **before** `002_packet_analysis.sql`, which alters that table to add capture/import metadata. Migrations `004_live_capture.sql` (adds `capture_source`) and `008_module5_alert_management.sql` (indexes packet capture cursors) also depend on it. On existing databases where `network_packets` was created outside the migration chain, `001b` is an `IF NOT EXISTS` no-op.
- Migrations must be applied **in the listed order**; later files assume earlier tables/columns exist. The Module 5 migrations (008–011) additionally require explicit review/approval before application — see `backend/docs/alert_management.md`.

Adopting an existing database (applied by hand before tracking existed):

```powershell
.\.venv\Scripts\python.exe scripts\migrate.py baseline <version> --expect-database netshield   # e.g. baseline 011
```

`baseline` is explicit-only (never run at startup), executes **no** historical migrations, and refuses unless the database is empty of tracking records **and** every required schema object (tables, columns, constraints, indexes, permissions, gates row) for the claimed version and all earlier versions is present; failures are listed. It then records tracking rows with the *current* files' checksums in one transaction. **Limitation:** a baseline checksum proves the file's content now — it cannot by itself prove the exact historical SQL that originally created the database, so only baseline a database whose provenance you trust. After baselining, run `verify`, then `apply` for anything newer.

Structural drift detection: checksum verification proves applied files were not edited; `verify` (and startup, and `apply` for already-applied migrations) additionally compares live catalog metadata against the expected schema contract — tables, column types/nullability, primary keys, foreign keys, unique constraints, indexes, permission/role/clearance seed rows, the Module 5 gates singleton row, and the evaluator cursor function from 012. Mismatches are reported by migration/object (e.g. `[009] column public.prediction_alerts.prediction_rationale is missing`) and verification fails; verification is read-only and never repairs anything. CHECK-constraint definitions are not compared (types/nullability/keys/indexes/seeds are).

Maintenance window for migrations 009–011 (and any populated-table migration): backfills (`UPDATE`s), `SET NOT NULL` scans, validating `ADD CHECK`/`ADD FOREIGN KEY`, and non-concurrent unique/index builds inside the migration transaction take locks (up to `ACCESS EXCLUSIVE` for `ALTER TABLE`) and scan populated tables, blocking writers for their duration. Expected Module 5 table sizes in this platform are small, so this is normally brief, but **no production-scale benchmark has been run** — treat the following as required procedure for any non-trivial database: (1) take a backup first (`pg_dump` custom format and test your restore path); (2) stop the application (evaluator and capture writers included) for the migration window; (3) run `migrate.py apply --expect-database <database-name>`, then `migrate.py verify`; (4) restart the application. Migrations 009–011 are intentionally **not rewritten** to avoid breaking checksums on databases where they already applied; staged `NOT VALID` + validating/`CONCURRENTLY` techniques cannot run inside the runner's single transaction and would require a runner redesign if table sizes ever make these locks unacceptable.

#### Step 2E real-PostgreSQL integration harness (prepared, not yet executed)

All migration behavior above is currently proven only by **mocked/static tests** (`backend/tests/test_migration_runner.py`, `test_migration_foundation.py`, `test_module5_live_flow_evaluator.py` — fake connections, no server). A dedicated opt-in harness, `backend/tests/test_postgres_migration_integration.py`, is **prepared but has not been executed against PostgreSQL**; do not treat the scenarios as validated until Step 2E actually runs them. In the normal suite its database tests are skipped (4 always-on safety meta-tests run; 8 scenario tests skip).

The harness targets only the disposable databases `netshield_migration_test` and `netshield_migration_test_base` (fixed allowlist; the development database `netshield` is always refused), requires `NETSHIELD_RUN_POSTGRES_TESTS=1` **and** `NETSHIELD_TEST_DATABASE_NAME=netshield_migration_test`, never creates/drops databases, never prints credentials, and bounds subprocesses with timeouts. Scenarios: **A** fresh apply → 13 rows → `verify` ×2 → idempotent re-apply; **B** failing-migration rollback (table + tracking row atomic) and resume; **C** drift injection (dropped `incidents.reason`, removed permission seed, dropped required index) → verify/startup/`/health` 503, no auto-repair; **D** baseline adoption on the second database (001–008 applied by hand, CLI `baseline 008 --expect-database netshield_migration_test_base`, then 009–012; incomplete 011 claim rejected first); **E** interleaved per-capture evaluator cursors A/B/C with restart/no-duplicate checks; **F** two concurrent `apply` processes serialized by the advisory lock to exactly 13 rows.

Planned execution-stage PowerShell sequence (**not run during preparation**; run only with approval, from `backend/`, after provisioning the disposable databases owned by your configured database role — substitute your role name; passwords come from `.env` and are never printed):

```powershell
pg_isready -h localhost -p 5432
psql -h localhost -p 5432 -U <configured-role> -c "CREATE DATABASE netshield_migration_test;"
psql -h localhost -p 5432 -U <configured-role> -c "CREATE DATABASE netshield_migration_test_base;"
$env:NETSHIELD_RUN_POSTGRES_TESTS='1'; $env:NETSHIELD_TEST_DATABASE_NAME='netshield_migration_test'
.\.venv\Scripts\python.exe -m unittest tests.test_postgres_migration_integration -v
```

Ordering precondition: scenarios **A** and **F** each require an *empty* `netshield_migration_test` (they skip loudly otherwise), while **B/C/E** need a fully-applied one (the harness applies via the runner itself). Suggested order: fresh empty DB → run **F** first (leaves the DB fully applied) → run **B/C/E** → drop/recreate the disposable test DB empty → run **A** → run **D** against the untouched second database. Assumed but unverified until first execution: drift-spec canonical type/constraint strings render as expected on PostgreSQL 18, psycopg2 multi-statement execution of plpgsql bodies works as the runner assumes, and `frame_number` values chosen by scenario E satisfy any uniqueness constraints.

### 2. Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
notepad .env   # set DATABASE_PASSWORD, JWT_SECRET, ADMIN_* values
```

Create the initial admin (credentials come from `.env` — never hardcoded):

```powershell
python scripts\create_admin.py
```

Run the API (works from the project root or `backend/` — `.env` is resolved relative to `backend/app/config.py`):

```powershell
# From project root:
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --app-dir backend --port 8000

# Or from backend/:
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

API docs: http://localhost:8000/docs

### 3. Frontend

```powershell
cd "C:\Users\saila\OneDrive\Desktop\NetShield AI\frontend"
npm install
copy .env.example .env
npm run dev
```

Open http://localhost:5173 — Vite proxies `/api` to `localhost:8000`.

## API Endpoints (prefix `/api/v1`)

| Method | Endpoint | Auth / Permission |
|---|---|---|
| POST | `/auth/login` | public, rate-limited (5/5min), audited |
| POST | `/auth/refresh` | refresh cookie; rotates tokens |
| POST | `/auth/logout` | Bearer; revokes refresh token |
| GET | `/auth/me` | Bearer |
| POST | `/auth/me/password` | Bearer; revokes all sessions |
| GET/POST | `/users` | `users.view` / `users.create` |
| GET/PUT | `/users/{id}` | `users.view` / `users.update` |
| POST | `/users/{id}/status` | `users.activate` |
| PUT | `/users/{id}/roles` | `users.assign_roles` |
| GET | `/roles`, `/roles/permissions` | `roles.view` |
| GET/PUT | `/roles/{id}/permissions` | `roles.view` / `roles.manage` |
| GET/POST | `/teams` | `teams.view` / `teams.create` |
| GET/PUT/DELETE | `/teams/{id}` | view / `teams.update` / `teams.delete` |
| POST/DELETE | `/teams/{id}/members[/{user_id}]` | `teams.manage_members` |
| GET | `/audit-logs` | `audit.view` (team leads see team-scoped logs) |
| GET | `/dashboard/stats` | any authenticated user (role-scoped) |
| GET | `/network/packets/export.csv` | `reports.generate`; streams filtered packet metadata |

## Security notes

- Passwords hashed with **bcrypt**; never stored or logged in plaintext.
- Access tokens: JWT HS256, 30 min expiry, held **in memory only**.
- Refresh tokens: random 256-bit, **SHA-256 hashed at rest**, HttpOnly cookie, rotation + revocation on logout/password change.
- Login throttling: 5 attempts / 5 min per IP+identifier.
- Failed logins (including unknown usernames) are audit-logged with actor=NULL.
- Audit logs are **insert-only** — no update/delete endpoints exist.
- Set `COOKIE_SECURE=true` and strong `JWT_SECRET`/`DATABASE_PASSWORD` in production; serve over HTTPS.

## Project structure

```
NetShield AI/
├── backend/
│   ├── app/
│   │   ├── main.py               # FastAPI app, router registration
│   │   ├── config.py             # env-based settings
│   │   ├── database.py           # psycopg2 connection pool
│   │   ├── security.py           # bcrypt + JWT helpers
│   │   ├── dependencies.py       # get_current_user, require_permissions
│   │   ├── rate_limit.py         # login throttle
│   │   ├── models/schemas.py     # Pydantic request models
│   │   ├── repositories/         # SQL per domain (user, role, team, audit, token)
│   │   ├── services/             # business logic + audit calls
│   │   └── routers/              # auth, users, roles, teams, audit, dashboard
│   ├── migrations/                 # numbered SQL migrations, applied in order (001, 001b, 002 … 011)
│   ├── scripts/create_admin.py
│   ├── requirements.txt, .env.example
├── frontend/
│   └── src/{api,context,components,pages}
└── README.md
```

## Windows live packet capture

Live capture uses Scapy 2.6.1 with Npcap 1.89 on Windows. Install Scapy from the
backend requirements and keep Npcap installed and running. Npcap's service must
remain available, and Windows may require elevated privileges depending on the
selected adapter and Npcap installation options.

The capture foundation stores metadata only: timestamp, IP addresses, ports,
protocol, packet size, traffic direction, capture session, frame number, and
capture source. It does not store packet payloads or application content.

The Traffic Monitor can export historical, live, or combined packet metadata
as CSV. The authenticated `/api/v1/network/packets/export.csv` endpoint accepts
the packet filters used by the monitor and streams every matching row in
bounded database batches, independently of the visible packet page. CSV rows
include their capture source and available packet metadata; no payload or
application content is exported.

PCAPNG export is not supported. Historical imports contain metadata only, and
live capture discards raw packet bytes after extracting metadata. Without the
original frame bytes, a genuine PCAPNG cannot be reconstructed; synthesizing
packet contents would be misleading.

Apply migration `migrations/004_live_capture.sql` after migrations `001_init.sql`,
`001b_network_packets_base.sql` (creates `public.network_packets`),
`002_packet_analysis.sql`, and `003_module2_permissions.sql`.

## Module 2+ readiness

New modules (Network Monitoring, Anomaly Detection, Intrusion Prediction, Alert Management, Analytics) plug in as additional `routers/` + `services/` + `repositories/`, new permission seeds in a new migration, and new frontend pages — the auth/RBAC/audit infrastructure is shared.
