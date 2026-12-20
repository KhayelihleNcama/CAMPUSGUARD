from datetime import datetime, timezone
import psycopg
import pytest

from app import create_app
from app.config import Config


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-incidents-secret-key"


class FakeTransaction:
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        self.db.in_transaction = True
        return self

    def __exit__(self, exc_type, exc, tb):
        self.db.in_transaction = False
        return False


class FakeCursor:
    def __init__(self, db):
        self.db = db
        self._one = None
        self._many = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None):
        query = " ".join(sql.split()).upper()
        self.db.queries.append(query)
        self._one = None
        self._many = []

        if "FROM ZONES Z JOIN CAMPUSES C" in query:
            assert params is not None
            zone_id, campus_id = params
            if (campus_id, zone_id) in self.db.valid_zones:
                self._one = {"zone_id": zone_id}

        elif "FROM INCIDENT_CATEGORIES" in query:
            assert params is not None
            (category_id,) = params
            if category_id in self.db.valid_categories:
                self._one = {"category_id": category_id}

        elif query.startswith("INSERT INTO INCIDENTS"):
            assert params is not None
            (
                reporter_id,
                campus_id,
                zone_id,
                category_id,
                title,
                description,
                is_sos,
            ) = params
            incident_id = self.db.next_id
            self.db.next_id += 1
            record = {
                "incident_id": incident_id,
                "reporter_id": reporter_id,
                "campus_id": campus_id,
                "zone_id": zone_id,
                "category_id": category_id,
                "title": title,
                "description": description,
                "is_sos": is_sos,
                "verification_status": "UNVERIFIED",
                "workflow_status": "OPEN",
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self.db.incidents[incident_id] = record
            self._one = dict(record)

        elif "FROM OFFICER_PROFILES OP" in query:
            assert params is not None
            campus_id, zone_id = params
            self._many = [
                {"user_id": o["user_id"]}
                for o in self.db.available_officers
                if o["campus_id"] == campus_id and o["zone_id"] in (zone_id, None)
            ]

        elif "INSERT INTO NOTIFICATIONS" in query:
            assert params is not None
            incident_id, recipient_id = params
            self.db.notifications.append(
                {
                    "incident_id": incident_id,
                    "recipient_id": recipient_id,
                    "channel": "IN_APP",
                    "delivery_status": "PENDING",
                }
            )

        elif query.startswith("INSERT INTO AUDIT_LOGS"):
            self.db.audit_logs.append(params)
            self.db.audit_transaction_states.append(self.db.in_transaction)

        elif "WHERE REPORTER_ID = %S" in query:
            assert params is not None
            (user_id,) = params
            self._many = [
                dict(inc)
                for inc in self.db.incidents.values()
                if inc["reporter_id"] == user_id
            ]

        elif "WHERE I.VERIFICATION_STATUS = 'VERIFIED'" in query:
            self._many = [
                {
                    "incident_id": inc["incident_id"],
                    "campus_id": inc["campus_id"],
                    "zone_id": inc["zone_id"],
                    "category_name": self.db.valid_categories.get(inc["category_id"], "General"),
                    "title": inc["title"],
                    "is_sos": inc["is_sos"],
                    "workflow_status": inc["workflow_status"],
                    "created_at": inc["created_at"],
                }
                for inc in self.db.incidents.values()
                if inc["verification_status"] == "VERIFIED"
                and inc["workflow_status"] in ("OPEN", "ASSIGNED", "IN_PROGRESS")
            ]

        elif "FROM INCIDENTS WHERE INCIDENT_ID = %S FOR UPDATE" in query:
            assert params is not None
            if self.db.lock_error:
                raise psycopg.errors.LockNotAvailable("incident locked")
            (incident_id,) = params
            inc = self.db.incidents.get(incident_id)
            if inc:
                self._one = {
                    "incident_id": inc["incident_id"],
                    "verification_status": inc["verification_status"],
                    "workflow_status": inc["workflow_status"],
                }

        elif query.startswith("UPDATE INCIDENTS"):
            assert params is not None
            decision, next_workflow, incident_id = params
            inc = self.db.incidents[incident_id]
            inc["verification_status"] = decision
            inc["workflow_status"] = next_workflow
            self._one = {
                "incident_id": inc["incident_id"],
                "verification_status": inc["verification_status"],
                "workflow_status": inc["workflow_status"],
            }

        elif query.startswith("INSERT INTO INCIDENT_VERIFICATIONS"):
            self.db.verifications.append(params)

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._many


class FakeConnection:
    def __init__(self):
        self.valid_zones = {(1, 10), (1, 20)}
        self.valid_categories = {1: "Suspicious Activity", 4: "Assault / Physical Threat"}
        self.available_officers = [{"user_id": 50, "campus_id": 1, "zone_id": 10}]
        self.incidents = {}
        self.notifications = []
        self.verifications = []
        self.audit_logs = []
        self.audit_transaction_states = []
        self.in_transaction = False
        self.lock_error = False
        self.queries = []
        self.next_id = 100

    def transaction(self):
        return FakeTransaction(self)

    def cursor(self, row_factory=None):
        return FakeCursor(self)


@pytest.fixture()
def fake_db():
    return FakeConnection()


@pytest.fixture()
def app(fake_db, monkeypatch):
    application = create_app(TestConfig)
    monkeypatch.setattr("app.routes.incidents.get_db", lambda _app: fake_db)
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


def set_session(client, user_id: int, role: str):
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["role"] = role


def test_submit_incident_links_authenticated_reporter_and_starts_unverified(client, fake_db):
    set_session(client, user_id=12, role="STUDENT")

    res = client.post(
        "/incidents",
        json={
            "campus_id": 1,
            "zone_id": 10,
            "category_id": 1,
            "title": "Flickering lights near library",
            "description": "Dim lighting along the main walkway after 18:00.",
        },
    )
    assert res.status_code == 201
    body = res.get_json()
    incident_id = body["incident_id"]

    assert body["verification_status"] == "UNVERIFIED"
    assert body["workflow_status"] == "OPEN"
    assert body["is_sos"] is False
    assert fake_db.incidents[incident_id]["reporter_id"] == 12
    assert any(p[1] == "INCIDENT_SUBMITTED" for p in fake_db.audit_logs)


def test_sos_triggers_priority_notifications_for_matching_officers(client, fake_db):
    set_session(client, user_id=15, role="STAFF")

    res = client.post(
        "/incidents/sos",
        json={
            "campus_id": 1,
            "zone_id": 10,
            "category_id": 4,
            "description": "Immediate assistance requested near Gate 1.",
        },
    )
    assert res.status_code == 201
    body = res.get_json()
    assert body["is_sos"] is True
    assert body["notifications_queued"] == 1
    assert fake_db.notifications[0]["recipient_id"] == 50
    assert fake_db.notifications[0]["incident_id"] == body["incident_id"]


def test_map_hides_unverified_incidents_and_omits_reporter_id(client, fake_db):
    set_session(client, user_id=12, role="STUDENT")

    create_res = client.post(
        "/incidents",
        json={
            "campus_id": 1,
            "zone_id": 10,
            "category_id": 1,
            "title": "Unverified report",
            "description": "Should not show up on map before verification.",
        },
    )
    incident_id = create_res.get_json()["incident_id"]

    before = client.get("/incidents/map")
    assert before.status_code == 200
    assert before.get_json()["incidents"] == []

    # Verify as an officer, then re-check the map payload.
    set_session(client, user_id=50, role="OFFICER")
    verify_res = client.post(
        f"/incidents/{incident_id}/verify",
        json={"decision": "VERIFIED", "notes": "Confirmed by patrol"},
    )
    assert verify_res.status_code == 200

    set_session(client, user_id=12, role="STUDENT")
    after = client.get("/incidents/map")
    assert after.status_code == 200
    items = after.get_json()["incidents"]
    assert len(items) == 1
    assert items[0]["incident_id"] == incident_id
    assert "reporter_id" not in items[0]


def test_student_cannot_verify_incident_returns_403(client, fake_db):
    fake_db.incidents[101] = {
        "incident_id": 101,
        "reporter_id": 12,
        "campus_id": 1,
        "zone_id": 10,
        "category_id": 1,
        "title": "Pending report",
        "description": "Awaiting verification",
        "is_sos": False,
        "verification_status": "UNVERIFIED",
        "workflow_status": "OPEN",
        "created_at": "2026-12-19T04:00:00+00:00",
    }
    set_session(client, user_id=12, role="STUDENT")

    res = client.post("/incidents/101/verify", json={"decision": "VERIFIED"})
    assert res.status_code == 403


def test_rejecting_incident_closes_workflow_and_records_verification(client, fake_db):
    fake_db.incidents[102] = {
        "incident_id": 102,
        "reporter_id": 12,
        "campus_id": 1,
        "zone_id": 10,
        "category_id": 1,
        "title": "Duplicate report",
        "description": "Already logged",
        "is_sos": False,
        "verification_status": "UNVERIFIED",
        "workflow_status": "OPEN",
        "created_at": "2026-12-19T04:00:00+00:00",
    }
    set_session(client, user_id=50, role="OFFICER")

    res = client.post(
        "/incidents/102/verify",
        json={"decision": "REJECTED", "notes": "Duplicate submission"},
    )
    assert res.status_code == 200
    assert res.get_json() == {
        "incident_id": 102,
        "verification_status": "REJECTED",
        "workflow_status": "CLOSED",
    }
    assert len(fake_db.verifications) == 1
    assert any(p[1] == "INCIDENT_REJECTED" for p in fake_db.audit_logs)
    assert fake_db.audit_transaction_states[-1] is True
    assert any("FOR UPDATE NOWAIT" in query for query in fake_db.queries)


def test_verification_lock_contention_returns_409(client, fake_db):
    fake_db.incidents[103] = {
        "incident_id": 103,
        "reporter_id": 12,
        "campus_id": 1,
        "zone_id": 10,
        "category_id": 1,
        "title": "Locked report",
        "description": "Being reviewed by another officer",
        "is_sos": False,
        "verification_status": "UNVERIFIED",
        "workflow_status": "OPEN",
        "created_at": "2026-12-19T04:00:00+00:00",
    }
    fake_db.lock_error = True
    set_session(client, user_id=50, role="OFFICER")

    response = client.post(
        "/incidents/103/verify",
        json={"decision": "VERIFIED"},
    )

    assert response.status_code == 409
    assert response.get_json() == {
        "error": "Another reviewer is currently updating this incident"
    }
