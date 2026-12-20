
# CAMPUSGUARD

A campus security backend built with **Flask** and **PostgreSQL 18**. It handles the full incident lifecycle (report, verify, alert, assign, resolve) with role-based access control, concurrency-safe officer assignment, and atomic audit logging.

Built for DUT (PBDV301 / PBDE401). Seeded campuses: Steve Biko (SBC), ML Sultan (MLS), Ritson (RIT).

## Features

- **Incident lifecycle:** submit, verify or reject, publish alerts, self-assign, release, resolve.
- **Session-based auth with RBAC:** `ADMIN`, `SECURITY_OFFICER` and `DISPATCHER` can act on incidents; `STUDENT` and `STAFF` can report. Self-requested admin roles are downgraded at registration, and registration is limited to DUT email domains (e.g. `@dut4life.ac.za`, `@dut.ac.za`).
- **Concurrency safety:** row locking with `FOR UPDATE NOWAIT`, transactional updates, and a partial unique index (`uq_active_assignment_per_incident`, `WHERE status = 'ACTIVE'`) so an incident can never have two active officers. Conflicts return HTTP 409.
- **Audit trail:** state transitions are written to `audit_logs` in the same transaction as the change. `audit_logs_actor_id_fkey` uses `ON DELETE SET NULL`, so history survives user deletion.
- **Alert gating:** alerts can only be published for `VERIFIED` incidents.

## Tech Stack

Python, Flask, psycopg v3 (`dict_row`), PostgreSQL 18, pytest.

## System Architecture

```mermaid
flowchart TB
    Client["Clients<br/>Students, Staff, Officers, Dispatchers, Admins"]

    subgraph Flask["Flask Application - create_app()"]
        direction TB
        Session["Session Auth and RBAC<br/>login_required, role gates"]

        subgraph Routes["Blueprints - app/routes"]
            direction LR
            Auth["auth_bp<br/>/api/auth"]
            Campuses["campuses_bp<br/>/api/campuses"]
            Incidents["incidents_bp<br/>/api/incidents"]
            Assign["assignments_bp<br/>self-assign, release, resolve"]
            Verify["verifications_bp<br/>verify, reject"]
            Alerts["alerts_bp<br/>/api/alerts"]
        end

        subgraph Services["Services - app/services"]
            direction LR
            AS["assignment_service<br/>zone and campus checks, locking"]
            VS["verification_service<br/>status transitions, locking"]
        end

        DBLayer["get_db()<br/>per-request psycopg connection on g<br/>closed on teardown_appcontext"]
    end

    subgraph PG["PostgreSQL 18 - campusguard"]
        direction TB
        Ref[("Reference data<br/>campuses, zones, incident_categories")]
        Core[("Core data<br/>users, officer_profiles, incidents,<br/>incident_updates, notifications")]
        Workflow[("Workflow<br/>incident_verifications, incident_assignments,<br/>alerts")]
        Audit[("audit_logs<br/>actor_id ON DELETE SET NULL")]
        Guard{{"uq_active_assignment_per_incident<br/>partial unique index, status = ACTIVE"}}
    end

    Client -->|"HTTP / JSON"| Session
    Session --> Routes
    Auth --> DBLayer
    Campuses --> DBLayer
    Incidents --> DBLayer
    Alerts --> DBLayer
    Assign --> AS
    Verify --> VS
    AS --> DBLayer
    VS --> DBLayer
    DBLayer -->|"psycopg v3, dict_row"| PG
    Workflow --- Guard
    Core -. "same transaction" .-> Audit
    Workflow -. "same transaction" .-> Audit
```

### Self-assignment flow (concurrency-safe)

```mermaid
sequenceDiagram
    autonumber
    actor Officer
    participant API as assignments_bp
    participant Svc as assignment_service
    participant DB as PostgreSQL

    Officer->>API: POST /api/incidents/id/self-assign
    API->>API: Check session and role
    alt not logged in
        API-->>Officer: 401
    else role not allowed
        API-->>Officer: 403
    else authorised
        API->>Svc: self_assign(incident_id, officer)
        Svc->>DB: BEGIN
        Svc->>DB: SELECT incident FOR UPDATE NOWAIT
        alt row locked by another request
            DB-->>Svc: lock_not_available
            Svc-->>Officer: 409 Conflict
        else incident missing
            Svc-->>Officer: 404
        else lock acquired
            Svc->>Svc: Verified? Campus and zone match?
            Svc->>DB: INSERT incident_assignments (ACTIVE)
            alt partial unique index violated
                DB-->>Svc: UniqueViolation
                Svc->>DB: ROLLBACK
                Svc-->>Officer: 409 Conflict
            else inserted
                Svc->>DB: UPDATE incident status to ASSIGNED
                Svc->>DB: INSERT audit_logs
                Svc->>DB: COMMIT
                Svc-->>Officer: 201 Created
            end
        end
    end
```

## Project Structure

```
CAMPUSGUARD/
├── app/
│   ├── __init__.py              # create_app(), get_db(), blueprint registration
│   ├── routes/                  # auth, campuses, incidents, assignments, verifications, alerts
│   └── services/                # assignment_service.py, verification_service.py
├── sql/
│   ├── schema.sql               # 12 tables, constraints, indexes
│   └── seed.sql                 # campuses, zones, incident categories
├── tests/                       # pytest suite (64 tests)
├── .env                         # local only, never committed
└── .gitignore
```

## Database Schema

Twelve tables: `campuses`, `zones`, `incident_categories`, `users`, `officer_profiles`, `incidents`, `incident_verifications`, `incident_assignments`, `incident_updates`, `alerts`, `notifications`, `audit_logs`.

## Getting Started

### 1. Prerequisites

- Python 3.x with a virtual environment at `.venv`
- PostgreSQL 18 with a database named `campusguard`

### 2. Install

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install flask "psycopg[binary]" python-dotenv pytest
```

### 3. Create the database

In pgAdmin 4, create `campusguard`, open a Query Tool **connected to `campusguard`** (not `postgres`), then run in order:

1. `sql/schema.sql`
2. `sql/seed.sql`

Check the seed worked:

```sql
SELECT code, name FROM campuses;                 -- expect 3 rows
SELECT COUNT(*) FROM incident_categories;        -- expect 5
```

### 4. Configure environment

Create a `.env` in the project root:

```env
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/campusguard
SECRET_KEY=replace-with-a-random-local-secret
SESSION_COOKIE_SECURE=false
```

URL-encode special characters in the password (`@` becomes `%40`). Set `SESSION_COOKIE_SECURE=true` in any HTTPS deployment.

For the current PowerShell session:

```powershell
$env:DATABASE_URL = "postgresql://postgres:<password>@localhost:5432/campusguard"
$env:FLASK_APP = "app:create_app"
```

### 5. Run

```powershell
.\.venv\Scripts\python.exe -m flask run --host 127.0.0.1 --port 5000
```

Smoke test (in a second terminal):

```powershell
curl http://127.0.0.1:5000/health
curl http://127.0.0.1:5000/api/campuses/
curl http://127.0.0.1:5000/api/alerts/
```

The "development server" warning from Flask is normal locally and not suitable for production.

## API Overview

Each blueprint defines its own `/api/...` prefix. Register them in `create_app()` without extra `url_prefix` overrides, in this order:

| Order | Blueprint | Routes |
|---|---|---|
| 1 | `auth_bp` | `/api/auth/...` (register, login, logout) |
| 2 | `campuses_bp` | `GET /api/campuses/` |
| 3 | `incidents_bp` | `/api/incidents/...` (submit, map, officer queue) |
| 4 | `assignments_bp` | `POST /api/incidents/<id>/self-assign`, `/release`, `/resolve` |
| 5 | `verifications_bp` | `POST /api/incidents/<id>/verify`, `/reject` |
| 6 | `alerts_bp` | `GET` and `POST /api/alerts/` |

Common responses: `401` unauthenticated, `403` wrong role or zone/campus mismatch, `404` missing incident, `409` conflict (already assigned, lock contention, or unverified incident for alerts).

Print the live incident routes after any blueprint change:

```powershell
@'
from app import create_app

app = create_app()
for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
    if "/api/incidents/" in rule.rule:
        methods = ",".join(sorted(rule.methods - {"HEAD", "OPTIONS"}))
        print(f"{methods:6} {rule.rule} -> {rule.endpoint}")
'@ | .\.venv\Scripts\python.exe -
```

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest -v --tb=short tests
```

Tests cover alerts, assignments (including lock contention and unique-violation handling), auth, campuses, incidents and RBAC. Some tests use in-memory fake connections, so they run fast and do not modify live data. Clean up any smoke-test rows so seeded campuses and zones stay untouched.

## Verifying Database Constraints

```sql
-- Unique and partial indexes
SELECT c.relname AS table_name, i.relname AS index_name,
       ix.indisunique AS is_unique, ix.indisvalid AS is_valid,
       pg_get_expr(ix.indpred, ix.indrelid) AS partial_predicate
FROM pg_index ix
JOIN pg_class c ON c.oid = ix.indrelid
JOIN pg_class i ON i.oid = ix.indexrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN ('incident_assignments', 'audit_logs')
  AND ix.indisunique
ORDER BY c.relname, i.relname;

-- Foreign keys
SELECT con.conrelid::regclass AS table_name, con.conname AS constraint_name,
       pg_get_constraintdef(con.oid, true) AS definition,
       con.convalidated AS is_validated
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN ('incident_assignments', 'audit_logs')
  AND con.contype = 'f'
ORDER BY table_name, constraint_name;
```

## Git Hygiene

Make sure `.gitignore` contains the following before the first commit or push:

```gitignore
.venv/
__pycache__/
*.py[cod]
.pytest_cache/
.env
cookies.txt
*.log
```

Then confirm nothing sensitive is tracked: `git ls-files` should not list `.env` or `cookies.txt`.

## Troubleshooting

- **`password authentication failed`:** check the password in `DATABASE_URL` and URL-encode special characters.
- **Empty `campuses` / `zones`:** `seed.sql` was not run in the `campusguard` database. Re-run it in a Query Tool connected to `campusguard`.
- **404 on a new route:** the blueprint is not registered in `app/__init__.py`, or Flask needs a restart.
- **`flask.exe` launcher fails after moving the project:** run `python -m flask run` instead, or recreate `.venv`.

## Status

Backend core complete with 64/64 tests passing. Remaining work is integration verification and release readiness.
=======
# CAMPUSGUARD

## Local development

Copy `.env.example` to `.env` and set `DATABASE_URL` to the PostgreSQL database
for this environment. Set `FLASK_APP=app:create_app` for Flask's application
factory. Set a unique `SECRET_KEY` outside local development; never commit `.env`.

In PowerShell, start the non-debug development server with:

```powershell
$env:FLASK_APP = "app:create_app"
$env:FLASK_DEBUG = "0"
Remove-Item Env:\FLASK_ENV -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe -m flask run --host 127.0.0.1 --port 5000
```

`create_app()` registers blueprints in this order: auth, campuses, incidents,
assignments, verifications, and alerts. Keep registrations in the factory so
each app instance receives one registration of each blueprint.

## Pre-release checks

- Run the complete test suite:
  `.\.venv\Scripts\python.exe -m pytest -v --tb=short tests`
- Back up the target database and apply reviewed schema migrations before
  deploying code that depends on schema changes. This repository currently has
  no migration runner or migration scripts; `sql/schema.sql` contains starter
  reference seed data, not a complete schema migration.
- Confirm the database has the partial unique index
  `uq_active_assignment_per_incident`, the expected foreign keys, and the
  `audit_logs.actor_id` / `metadata_json` columns. The actor foreign key is
  expected to use `ON DELETE SET NULL`.
- Keep state changes and their audit writes in the same transaction. Test
  rollback paths before deployment.
- For a live smoke test, use isolated synthetic accounts and incidents. Verify
  audit rows before deleting test users (their deletion sets `actor_id` to
  `NULL`), then remove all smoke rows and cookie jars.
>>>>>>> 6206fac (chore: baseline CAMPUSGUARD backend, README, and pytest CI)
