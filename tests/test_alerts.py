from contextlib import contextmanager

import pytest

from app import create_app
from app.config import Config
from app.services.audit_service import record_audit_event


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-alerts-secret-key"


class FakeCursor:
    def __init__(self, db):
        self.db = db
        self.row = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None):
        query = " ".join(sql.split()).upper()
        self.db.queries.append((query, params, self.db.in_transaction))
        if query.startswith("SELECT ALERT_ID"):
            self.db.rows = [{"alert_id": 3, "title": "Campus notice"}]
        elif query.startswith("SELECT INCIDENT_ID"):
            assert params is not None
            self.row = self.db.incidents.get(params[0])
        elif query.startswith("INSERT INTO ALERTS"):
            assert params is not None
            incident_id, campus_id, zone_id, title, message, severity, _published_by = params
            self.row = {
                "alert_id": 17,
                "incident_id": incident_id,
                "campus_id": campus_id,
                "zone_id": zone_id,
                "title": title,
                "message": message,
                "severity": severity,
                "created_at": "2026-12-20T00:00:00+00:00",
            }
        elif query.startswith("INSERT INTO AUDIT_LOGS"):
            self.db.audits.append((params, self.db.in_transaction))

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.db.rows


class FakeConnection:
    def __init__(self):
        self.incidents = {
            1: {
                "incident_id": 1,
                "campus_id": 4,
                "zone_id": 12,
                "verification_status": "VERIFIED",
            },
            2: {
                "incident_id": 2,
                "campus_id": 4,
                "zone_id": 12,
                "verification_status": "UNVERIFIED",
            },
        }
        self.rows = []
        self.queries = []
        self.audits = []
        self.in_transaction = False

    @contextmanager
    def transaction(self):
        self.in_transaction = True
        try:
            yield
        finally:
            self.in_transaction = False

    def cursor(self):
        return FakeCursor(self)


@pytest.fixture()
def client(monkeypatch):
    app = create_app(TestConfig)
    db = FakeConnection()
    monkeypatch.setattr("app.routes.alerts.get_db", lambda: db)
    return app.test_client(), db


def _login(client, role="ADMIN"):
    with client.session_transaction() as session:
        session["user_id"] = 9
        session["role"] = role


def test_list_alerts_returns_alert_rows(client):
    test_client, _db = client
    response = test_client.get("/api/alerts/")

    assert response.status_code == 200
    assert response.get_json()["alerts"][0]["alert_id"] == 3


def test_list_alerts_binds_optional_filter_values(client):
    test_client, db = client

    response = test_client.get("/api/alerts/?campus_id=4&zone_id=12")

    assert response.status_code == 200
    query, params, _ = db.queries[0]
    assert "CAMPUS_ID = %S" in query
    assert "ZONE_ID = %S" in query
    assert params == [4, 12]


def test_publish_alert_requires_authorized_user(client):
    test_client, _db = client

    assert test_client.post("/api/alerts/", json={}).status_code == 401
    _login(test_client, "STUDENT")
    response = test_client.post("/api/alerts/", json={})

    assert response.status_code == 403


def test_publish_alert_requires_verified_incident(client):
    test_client, db = client
    _login(test_client)
    response = test_client.post(
        "/api/alerts/",
        json={"incident_id": 2, "title": "Notice", "message": "Details"},
    )

    assert response.status_code == 409
    assert not db.audits
    assert not any(query.startswith("INSERT INTO ALERTS") for query, _, _ in db.queries)


def test_publish_alert_inserts_alert_and_audit_in_one_transaction(client):
    test_client, db = client
    _login(test_client, "OFFICER")
    response = test_client.post(
        "/api/alerts/",
        json={
            "incident_id": 1,
            "title": "  Safety notice  ",
            "message": "  Use the west entrance. ",
            "severity": "high",
        },
    )

    assert response.status_code == 201
    assert response.get_json()["alert"]["severity"] == "HIGH"
    assert db.audits[0][1] is True
    audit_params = db.audits[0][0]
    assert audit_params[:4] == (9, "ALERT_PUBLISHED", "ALERT", "17")
    assert audit_params[4].obj == {"incident_id": 1, "severity": "HIGH"}
    assert [query.split(" ")[0:3] for query, _, _ in db.queries[-3:]] == [
        ["SELECT", "INCIDENT_ID,", "CAMPUS_ID,"],
        ["INSERT", "INTO", "ALERTS"],
        ["INSERT", "INTO", "AUDIT_LOGS"],
    ]


def test_audit_event_defaults_metadata_and_stringifies_entity_id():
    db = FakeConnection()

    record_audit_event(
        db,
        actor_id=None,
        action="TEST_AUDIT",
        entity_type="INCIDENT",
        entity_id=17,
    )

    params = db.audits[0][0]
    assert params[:4] == (None, "TEST_AUDIT", "INCIDENT", "17")
    assert params[4].obj == {}


@pytest.mark.parametrize(
    "payload",
    [
        {"incident_id": "not-an-id", "title": "Title", "message": "Body"},
        {"incident_id": 1, "title": "Title", "message": "Body", "severity": "urgent"},
        ["not", "an", "object"],
    ],
)
def test_publish_alert_rejects_invalid_input(client, payload):
    test_client, _db = client
    _login(test_client)
    response = test_client.post("/api/alerts/", json=payload)

    assert response.status_code == 400
