from contextlib import contextmanager
from typing import Any

import psycopg
import pytest

from app import create_app
from app.config import Config
from app.services.assignment_service import (
    AssignmentConflictError,
    ForbiddenZoneError,
    NotFoundError,
    release_assignment,
    resolve_assignment,
    self_assign_incident,
)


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
        self.row = None
        self.db.queries.append((query, params))

        if query.startswith("SELECT INCIDENT_ID"):
            if self.db.lock_error:
                raise psycopg.errors.LockNotAvailable("incident locked")
            self.row = self.db.incident
        elif query.startswith("SELECT U.USER_ID"):
            self.row = self.db.officer
        elif query.startswith("SELECT ASSIGNMENT_ID"):
            if "FOR UPDATE NOWAIT" in query:
                self.row = self.db.active_assignment
            else:
                self.row = {"assignment_id": 8} if self.db.has_active_assignment else None
        elif query.startswith("INSERT INTO INCIDENT_ASSIGNMENTS"):
            if self.db.unique_error:
                raise psycopg.errors.UniqueViolation("active assignment exists")
            assert params is not None
            incident_id, officer_id = params
            self.row = {
                "assignment_id": 20,
                "incident_id": incident_id,
                "officer_id": officer_id,
                "status": "ACTIVE",
            }
            self.db.assignments.append(self.row)
            self.db.active_assignment = self.row
        elif query.startswith("UPDATE INCIDENT_ASSIGNMENTS"):
            assert params is not None
            status, assignment_id = params
            self.db.active_assignment["status"] = status
            self.row = {
                **self.db.active_assignment,
                "assignment_id": assignment_id,
                "status": status,
            }
        elif query.startswith("UPDATE INCIDENTS"):
            if "SET WORKFLOW_STATUS = CASE" in query:
                if self.db.incident and self.db.incident["workflow_status"] == "OPEN":
                    self.db.incident["workflow_status"] = "ASSIGNED"
            else:
                assert params is not None
                self.db.incident["workflow_status"] = params[0]
        elif query.startswith("UPDATE OFFICER_PROFILES"):
            if "AVAILABILITY_STATUS = 'AVAILABLE'" in query:
                self.db.officer["availability_status"] = "AVAILABLE"
            else:
                self.db.officer["availability_status"] = "BUSY"
        elif query.startswith("INSERT INTO AUDIT_LOGS"):
            self.db.audits.append((params, self.db.in_transaction))

    def fetchone(self):
        return self.row


class FakeConnection:
    def __init__(self):
        self.incident = {
            "incident_id": 11,
            "campus_id": 4,
            "zone_id": 2,
            "verification_status": "VERIFIED",
            "workflow_status": "OPEN",
        }
        self.officer = {
            "user_id": 7,
            "active_campus_id": 4,
            "active_zone_id": None,
            "availability_status": "AVAILABLE",
        }
        self.has_active_assignment = False
        self.active_assignment = None
        self.lock_error = False
        self.unique_error = False
        self.in_transaction = False
        self.queries = []
        self.assignments = []
        self.audits = []

    @contextmanager
    def transaction(self):
        self.in_transaction = True
        try:
            yield
        finally:
            self.in_transaction = False

    def cursor(self, row_factory=None):
        return FakeCursor(self)


def test_self_assign_updates_incident_officer_and_audit_atomically():
    db: Any = FakeConnection()

    result = self_assign_incident(
        db, incident_id=11, officer_id=7, officer_role="OFFICER"
    )

    assert result.assignment_id == 20
    assert result.status == "ACTIVE"
    assert db.incident["workflow_status"] == "ASSIGNED"
    assert db.officer["availability_status"] == "BUSY"
    assert db.audits[0][1] is True
    audit_params = db.audits[0][0]
    assert audit_params[:4] == (7, "INCIDENT_SELF_ASSIGNED", "INCIDENT", "11")
    assert audit_params[4].obj == {
        "assignment_id": 20,
        "campus_id": 4,
        "zone_id": 2,
    }
    assert db.queries[0][0].endswith("FOR UPDATE NOWAIT")


def test_self_assign_rejects_unverified_incident():
    db: Any = FakeConnection()
    db.incident["verification_status"] = "UNVERIFIED"

    with pytest.raises(AssignmentConflictError, match="verified"):
        self_assign_incident(
            db, incident_id=11, officer_id=7, officer_role="OFFICER"
        )

    assert not db.assignments


def test_existing_assignment_conflicts_before_officer_availability_check():
    db: Any = FakeConnection()
    db.has_active_assignment = True
    db.officer["availability_status"] = "BUSY"

    with pytest.raises(AssignmentConflictError):
        self_assign_incident(
            db, incident_id=11, officer_id=7, officer_role="OFFICER"
        )

    assert len(db.queries) == 2


def test_self_assign_enforces_campus_and_zone():
    db: Any = FakeConnection()
    db.officer["active_campus_id"] = 9

    with pytest.raises(ForbiddenZoneError, match="campus"):
        self_assign_incident(
            db, incident_id=11, officer_id=7, officer_role="OFFICER"
        )


@pytest.mark.parametrize("failure", ["lock", "unique"])
def test_self_assign_maps_concurrency_errors_to_conflict(failure):
    db: Any = FakeConnection()
    if failure == "lock":
        db.lock_error = True
    else:
        db.unique_error = True

    with pytest.raises(AssignmentConflictError):
        self_assign_incident(
            db, incident_id=11, officer_id=7, officer_role="OFFICER"
        )


def test_self_assign_rejects_non_privileged_role():
    db: Any = FakeConnection()

    with pytest.raises(ForbiddenZoneError):
        self_assign_incident(
            db, incident_id=11, officer_id=7, officer_role="STUDENT"
        )

    assert not db.queries


@pytest.mark.parametrize(
    ("transition", "assignment_status", "workflow_status", "action"),
    [
        (release_assignment, "RELEASED", "OPEN", "INCIDENT_ASSIGNMENT_RELEASED"),
        (resolve_assignment, "COMPLETED", "RESOLVED", "INCIDENT_ASSIGNMENT_RESOLVED"),
    ],
)
def test_assignment_transition_updates_state_and_audit_atomically(
    transition, assignment_status, workflow_status, action
):
    db: Any = FakeConnection()
    db.active_assignment = {
        "assignment_id": 8,
        "incident_id": 11,
        "officer_id": 7,
        "status": "ACTIVE",
    }

    result = transition(
        db, incident_id=11, actor_user_id=7, actor_role="OFFICER"
    )

    assert result.assignment_id == 8
    assert result.status == assignment_status
    assert result.workflow_status == workflow_status
    assert db.active_assignment["status"] == assignment_status
    assert db.incident["workflow_status"] == workflow_status
    assert db.officer["availability_status"] == "AVAILABLE"
    assert db.audits[0][1] is True
    audit_params = db.audits[0][0]
    assert audit_params[:4] == (7, action, "INCIDENT", "11")
    assert audit_params[4].obj["assignment_id"] == 8


@pytest.mark.parametrize("transition", [release_assignment, resolve_assignment])
def test_assignment_transition_rejects_another_officer(transition):
    db: Any = FakeConnection()
    db.active_assignment = {
        "assignment_id": 8,
        "incident_id": 11,
        "officer_id": 7,
        "status": "ACTIVE",
    }

    with pytest.raises(ForbiddenZoneError, match="assigned officer"):
        transition(db, incident_id=11, actor_user_id=9, actor_role="OFFICER")

    assert db.active_assignment["status"] == "ACTIVE"
    assert not db.audits


@pytest.mark.parametrize("transition", [release_assignment, resolve_assignment])
def test_assignment_transition_requires_active_assignment(transition):
    db: Any = FakeConnection()

    with pytest.raises(AssignmentConflictError, match="active assignment"):
        transition(db, incident_id=11, actor_user_id=7, actor_role="OFFICER")

    assert not db.audits


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-assignment-secret-key"


def test_self_assign_route_requires_login():
    app = create_app(TestConfig)
    response = app.test_client().post("/api/incidents/11/self-assign")

    assert response.status_code == 401
    assert response.get_json() == {"error": "Authentication required"}
