import os
import uuid
import psycopg
from psycopg.rows import dict_row
import pytest
from typing import Any, cast

from app import create_app
from app.security import hash_password


def _database_url() -> str:
    return os.environ.get(
        "TEST_DATABASE_URL",
        os.environ.get(
            "DATABASE_URL",
            "postgresql://postgres:postgres@127.0.0.1:5432/campusguard",
        ),
    )


@pytest.fixture(scope="session")
def app():
    flask_app = create_app()
    flask_app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
    return flask_app


@pytest.fixture()
def client(app):
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture()
def db_conn():
    conn = psycopg.connect(_database_url(), row_factory=cast(Any, dict_row))
    try:
        yield conn
        conn.rollback()
    finally:
        conn.close()


@pytest.fixture()
def cleanup_incident(db_conn):
    created_ids: list[int] = []
    yield created_ids
    if not created_ids:
        return

    id_strs = [str(incident_id) for incident_id in created_ids]
    with db_conn.cursor() as cur:
        cur.execute(
            """
            DELETE FROM public.audit_logs
            WHERE entity_type = 'INCIDENT' AND entity_id = ANY(%s)
            """,
            (id_strs,),
        )
        cur.execute(
            "DELETE FROM public.incident_assignments WHERE incident_id = ANY(%s)",
            (created_ids,),
        )
        cur.execute(
            "DELETE FROM public.incidents WHERE incident_id = ANY(%s)",
            (created_ids,),
        )
    db_conn.commit()


def _create_test_user(conn, role: str, password: str = "TestPass123!") -> dict:
    suffix = uuid.uuid4().hex[:8]
    email = f"pytest.{role.lower()}.{suffix}@dut4life.ac.za"
    full_name = f"Pytest {role.title()} {suffix}"
    password_hash = hash_password(password)

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.users (
                full_name, email, password_hash, role, account_status
            )
            VALUES (%s, %s, %s, %s, 'ACTIVE')
            RETURNING user_id, email, role
            """,
            (full_name, email, password_hash, role),
        )
        row = cur.fetchone()
    conn.commit()
    return {
        "user_id": int(row["user_id"]),
        "email": row["email"],
        "role": row["role"],
        "password": password,
    }


@pytest.fixture()
def officer_user(db_conn):
    user = _create_test_user(db_conn, "OFFICER")
    try:
        yield user
    finally:
        _cleanup_test_user(db_conn, user["user_id"])


@pytest.fixture()
def officer_profile(db_conn, officer_user):
    user_id = officer_user["user_id"]
    with db_conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.officer_profiles (
                user_id,
                badge_number,
                active_campus_id,
                active_zone_id,
                availability_status,
                updated_at
            )
            VALUES (%s, %s, %s, %s, 'AVAILABLE', NOW())
            ON CONFLICT (user_id) DO UPDATE
                SET active_campus_id = EXCLUDED.active_campus_id,
                    active_zone_id = EXCLUDED.active_zone_id,
                    availability_status = EXCLUDED.availability_status,
                    updated_at = NOW()
            """,
            (user_id, f"PYTEST-{user_id}", 1, 1),
        )
    db_conn.commit()
    try:
        yield user_id
    finally:
        with db_conn.cursor() as cur:
            cur.execute(
                "DELETE FROM public.officer_profiles WHERE user_id = %s",
                (user_id,),
            )
        db_conn.commit()


@pytest.fixture()
def student_user(db_conn):
    user = _create_test_user(db_conn, "STUDENT")
    try:
        yield user
    finally:
        _cleanup_test_user(db_conn, user["user_id"])


def _cleanup_test_user(conn, user_id: int) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            DELETE FROM public.audit_logs
            WHERE actor_id = %s
               OR (entity_type = 'USER' AND entity_id = %s)
               OR (
                   entity_type = 'INCIDENT'
                   AND entity_id IN (
                       SELECT incident_id::text
                       FROM public.incidents
                       WHERE reporter_id = %s
                   )
               )
            """,
            (user_id, str(user_id), user_id),
        )
        cur.execute(
            """
            DELETE FROM public.incident_assignments
            WHERE officer_id = %s
               OR incident_id IN (
                   SELECT incident_id
                   FROM public.incidents
                   WHERE reporter_id = %s
               )
            """,
            (user_id, user_id),
        )
        cur.execute("DELETE FROM public.incidents WHERE reporter_id = %s", (user_id,))
        cur.execute("DELETE FROM public.officer_profiles WHERE user_id = %s", (user_id,))
        cur.execute("DELETE FROM public.users WHERE user_id = %s", (user_id,))
    conn.commit()
