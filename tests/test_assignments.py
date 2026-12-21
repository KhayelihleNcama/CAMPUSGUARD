import os
from typing import TypedDict
from uuid import uuid4

import psycopg
import pytest
from psycopg.rows import dict_row

from app import create_app
from app.config import Config
from app.services.assignment_service import (
    AssignmentConflictError,
    AssignmentResult,
    ForbiddenZoneError,
    NotFoundError,
    self_assign_incident,
)


class AssignmentTestData(TypedDict):
    incident_id: int
    zone_id: int
    other_zone_id: int | None
    officer_ok_id: int
    officer_zone_id: int


@pytest.fixture
def db_conn():
    dsn = os.environ.get("TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if not dsn:
        pytest.skip("Set TEST_DATABASE_URL or DATABASE_URL to run PostgreSQL integration tests")

    try:
        conn = psycopg.connect(dsn)
    except psycopg.Error as exc:
        pytest.skip(f"PostgreSQL integration database unavailable: {type(exc).__name__}")
    try:
        yield conn
    finally:
        conn.rollback()
        conn.close()


def _seed_incident_and_officers(conn: psycopg.Connection) -> AssignmentTestData:
    suffix = uuid4().hex
    with conn.transaction():
        with conn.cursor(row_factory=dict_row) as cur:
            campus = cur.execute(
                "SELECT campus_id FROM campuses WHERE is_active = TRUE ORDER BY campus_id LIMIT 1"
            ).fetchone()
            if campus is None:
                pytest.skip("Seeded active campus required")

            zone = cur.execute(
                """
                SELECT zone_id FROM zones
                WHERE campus_id = %s AND is_active = TRUE
                ORDER BY zone_id LIMIT 1
                """,
                (campus["campus_id"],),
            ).fetchone()
            category = cur.execute(
                """
                SELECT category_id FROM incident_categories
                WHERE is_active = TRUE ORDER BY category_id LIMIT 1
                """
            ).fetchone()
            if zone is None or category is None:
                pytest.skip("Seeded active zone and incident category required")

            other_zone = cur.execute(
                """
                SELECT zone_id FROM zones
                WHERE campus_id = %s AND is_active = TRUE AND zone_id <> %s
                ORDER BY zone_id LIMIT 1
                """,
                (campus["campus_id"], zone["zone_id"]),
            ).fetchone()

            officer_ok = cur.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, account_status)
                VALUES (%s, %s, 'test-only', 'OFFICER', 'ACTIVE')
                RETURNING user_id
                """,
                (f"Assignment Test {suffix}", f"assignment-{suffix}@dut.ac.za"),
            ).fetchone()
            assert officer_ok is not None
            officer_zone = cur.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, account_status)
                VALUES (%s, %s, 'test-only', 'OFFICER', 'ACTIVE')
                RETURNING user_id
                """,
                (f"Zone Test {suffix}", f"zone-{suffix}@dut.ac.za"),
            ).fetchone()
            assert officer_zone is not None

            cur.execute(
                """
                INSERT INTO officer_profiles (
                    user_id, active_campus_id, active_zone_id, availability_status
                )
                VALUES (%s, %s, %s, 'AVAILABLE')
                """,
                (
                    officer_ok["user_id"],
                    campus["campus_id"],
                    zone["zone_id"],
                ),
            )
            cur.execute(
                """
                INSERT INTO officer_profiles (
                    user_id, active_campus_id, active_zone_id, availability_status
                )
                VALUES (%s, %s, %s, 'AVAILABLE')
                """,
                (
                    officer_zone["user_id"],
                    campus["campus_id"],
                    other_zone["zone_id"] if other_zone else None,
                ),
            )

            incident = cur.execute(
                """
                INSERT INTO incidents (
                    reporter_id, campus_id, zone_id, category_id, title, description,
                    verification_status, workflow_status
                )
                VALUES (%s, %s, %s, %s, %s, 'Created by assignment integration test',
                        'VERIFIED', 'OPEN')
                RETURNING incident_id
                """,
                (
                    officer_ok["user_id"],
                    campus["campus_id"],
                    zone["zone_id"],
                    category["category_id"],
                    f"Assignment integration test {suffix}",
                ),
            ).fetchone()
            assert incident is not None

    return {
        "incident_id": incident["incident_id"],
        "zone_id": zone["zone_id"],
        "other_zone_id": other_zone["zone_id"] if other_zone else None,
        "officer_ok_id": officer_ok["user_id"],
        "officer_zone_id": officer_zone["user_id"],
    }


def _cleanup_test_rows(
    conn: psycopg.Connection, incident_id: int, *user_ids: int
) -> None:
    conn.rollback()
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM audit_logs WHERE entity_type = 'INCIDENT' AND entity_id = %s",
                (str(incident_id),),
            )
            cur.execute(
                "DELETE FROM incident_assignments WHERE incident_id = %s",
                (incident_id,),
            )
            cur.execute("DELETE FROM incidents WHERE incident_id = %s", (incident_id,))
            if user_ids:
                cur.execute(
                    "DELETE FROM officer_profiles WHERE user_id = ANY(%s)",
                    (list(user_ids),),
                )
                cur.execute(
                    "DELETE FROM users WHERE user_id = ANY(%s)",
                    (list(user_ids),),
                )


def test_role_rejection_before_db_lock(db_conn):
    with pytest.raises(ForbiddenZoneError) as exc:
        self_assign_incident(
            db_conn,
            incident_id=-1,
            officer_id=1,
            officer_role="STUDENT",
        )
    assert exc.value.status_code == 403


def test_zone_mismatch_raises_forbidden(db_conn):
    data = _seed_incident_and_officers(db_conn)
    try:
        if data["other_zone_id"] is None:
            pytest.skip("Need at least two active zones on one campus")

        with pytest.raises(ForbiddenZoneError) as exc:
            self_assign_incident(
                db_conn,
                incident_id=data["incident_id"],
                officer_id=data["officer_zone_id"],
                officer_role="OFFICER",
            )
        assert exc.value.status_code == 403
    finally:
        _cleanup_test_rows(
            db_conn,
            data["incident_id"],
            data["officer_ok_id"],
            data["officer_zone_id"],
        )


def test_duplicate_active_assignment_returns_conflict_and_http_409(
    db_conn, monkeypatch
):
    data = _seed_incident_and_officers(db_conn)
    try:
        result = self_assign_incident(
            db_conn,
            incident_id=data["incident_id"],
            officer_id=data["officer_ok_id"],
            officer_role="OFFICER",
        )
        assert isinstance(result, AssignmentResult)
        assert result.status == "ACTIVE"

        with pytest.raises(AssignmentConflictError) as exc:
            self_assign_incident(
                db_conn,
                incident_id=data["incident_id"],
                officer_id=data["officer_ok_id"],
                officer_role="OFFICER",
            )
        assert exc.value.status_code == 409

        app = create_app(Config)
        app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        monkeypatch.setattr(
            "app.routes.assignments.get_db", lambda _app: db_conn
        )
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = data["officer_ok_id"]
            session["role"] = "OFFICER"
            session["csrf_token"] = "assignment-test-token"
        response = client.post(
            f"/api/incidents/{data['incident_id']}/self-assign",
            headers={"X-CSRF-Token": "assignment-test-token"},
        )
        assert response.status_code == 409
    finally:
        _cleanup_test_rows(
            db_conn,
            data["incident_id"],
            data["officer_ok_id"],
            data["officer_zone_id"],
        )


def test_lock_contention_returns_conflict(db_conn):
    data = _seed_incident_and_officers(db_conn)
    dsn = os.environ.get("TEST_DATABASE_URL") or os.environ["DATABASE_URL"]
    locker_conn = None
    try:
        locker_conn = psycopg.connect(dsn)
        locker_conn.execute(
            "SELECT incident_id FROM incidents WHERE incident_id = %s FOR UPDATE",
            (data["incident_id"],),
        )

        with pytest.raises(AssignmentConflictError) as exc:
            self_assign_incident(
                db_conn,
                incident_id=data["incident_id"],
                officer_id=data["officer_ok_id"],
                officer_role="OFFICER",
            )
        assert exc.value.status_code == 409
    finally:
        if locker_conn is not None:
            locker_conn.rollback()
            locker_conn.close()
        _cleanup_test_rows(
            db_conn,
            data["incident_id"],
            data["officer_ok_id"],
            data["officer_zone_id"],
        )


def test_missing_incident_raises_not_found(db_conn):
    with pytest.raises(NotFoundError) as exc:
        self_assign_incident(
            db_conn,
            incident_id=-1,
            officer_id=1,
            officer_role="OFFICER",
        )
    assert exc.value.status_code == 404
