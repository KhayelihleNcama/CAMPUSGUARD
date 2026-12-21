from contextlib import contextmanager

import pytest
import psycopg

from app import create_app


class FakeCursor:
    """Minimal cursor supporting the alerts route's SELECT/INSERT flow."""

    def __init__(self, incident_row=None, alert_row=None, raise_pg_error=False):
        self._incident_row = incident_row
        self._alert_row = alert_row
        self._raise_pg_error = raise_pg_error
        self.executed = []
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None):
        if self._raise_pg_error:
            raise psycopg.Error("simulated database failure")
        normalized_sql = " ".join(sql.split())
        self.executed.append((normalized_sql, params))
        if normalized_sql.startswith("SELECT incident_id, campus_id, zone_id, verification_status"):
            self._row = self._incident_row
        elif normalized_sql.startswith("INSERT INTO alerts"):
            self._row = self._alert_row

    def fetchone(self):
        return self._row


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor
        self.committed = False
        self.rolled_back = False
        self.inserted_alerts = 0

    def cursor(self, row_factory=None):
        return self._cursor

    @contextmanager
    def transaction(self):
        try:
            yield
        except Exception:
            self.rolled_back = True
            raise
        else:
            self.committed = True


@pytest.fixture
def client():
    app = create_app()
    app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
    return app.test_client()


def _login_session(client, *, user_id: int, role: str):
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["role"] = role


def _sample_payload(incident_id: int = 12):
    return {
        "incident_id": incident_id,
        "title": "Campus Security Advisory",
        "message": "Exercise caution near the main walkway.",
        "severity": "HIGH",
    }


def test_publish_alert_requires_auth_401(client):
    resp = client.post("/api/alerts/", json=_sample_payload(12))
    assert resp.status_code == 401
    assert resp.get_json() == {"error": "Authentication required"}


@pytest.mark.parametrize("role", ["STUDENT", "STAFF", "GUEST"])
def test_publish_alert_forbidden_role_403(client, role):
    _login_session(client, user_id=25, role=role)

    resp = client.post("/api/alerts/", json=_sample_payload(12))
    assert resp.status_code == 403
    assert resp.get_json() == {"error": "Insufficient permissions"}


@pytest.mark.parametrize("verification_status", ["UNVERIFIED", "REJECTED"])
def test_publish_alert_rejects_unverified_incident_409(
    client, monkeypatch, verification_status
):
    _login_session(client, user_id=3, role="OFFICER")

    cursor = FakeCursor(
        incident_row={
            "incident_id": 12,
            "campus_id": 4,
            "zone_id": 2,
            "verification_status": verification_status,
        }
    )
    conn = FakeConnection(cursor)
    monkeypatch.setattr("app.routes.alerts.get_db", lambda: conn)

    resp = client.post("/api/alerts/", json=_sample_payload(12))
    assert resp.status_code == 409
    assert resp.get_json() == {
        "error": "Only VERIFIED incidents can publish alerts"
    }
    assert not any("INSERT INTO alerts" in sql for sql, _ in cursor.executed)


def test_publish_alert_missing_incident_404(client, monkeypatch):
    _login_session(client, user_id=3, role="ADMIN")

    cursor = FakeCursor(incident_row=None)
    conn = FakeConnection(cursor)
    monkeypatch.setattr("app.routes.alerts.get_db", lambda: conn)

    resp = client.post("/api/alerts/", json=_sample_payload(999))
    assert resp.status_code == 404
    assert resp.get_json() == {"error": "Incident not found"}


@pytest.mark.parametrize("role", ["ADMIN", "OFFICER"])
def test_publish_alert_verified_incident_201(client, monkeypatch, role):
    _login_session(client, user_id=3, role=role)

    created_alert = {
        "alert_id": 101,
        "incident_id": 12,
        "campus_id": 4,
        "zone_id": 2,
        "title": "Campus Security Advisory",
        "message": "Exercise caution near the main walkway.",
        "severity": "HIGH",
        "created_at": "2026-12-20T02:40:00Z",
    }
    cursor = FakeCursor(
        incident_row={
            "incident_id": 12,
            "campus_id": 4,
            "zone_id": 2,
            "verification_status": "VERIFIED",
        },
        alert_row=created_alert,
    )
    conn = FakeConnection(cursor)
    monkeypatch.setattr("app.routes.alerts.get_db", lambda: conn)

    resp = client.post("/api/alerts/", json=_sample_payload(12))
    assert resp.status_code == 201
    assert resp.get_json() == {"alert": created_alert}
    assert conn.committed is True
