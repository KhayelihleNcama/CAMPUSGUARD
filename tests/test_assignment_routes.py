import pytest

from app import create_app
from app.config import Config
from app.services.assignment_service import (
    AssignmentConflictError,
    AssignmentResult,
    AssignmentTransitionResult,
    ForbiddenZoneError,
    NotFoundError,
)


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-assignment-routes-secret-key"


@pytest.fixture
def client(monkeypatch):
    app = create_app(TestConfig)
    monkeypatch.setattr("app.routes.assignments.get_db", lambda _app: None)
    return app.test_client()


def _login_session(client, *, user_id: int, role: str):
    with client.session_transaction() as session:
        session["user_id"] = user_id
        session["role"] = role


def test_self_assign_requires_auth_401(client):
    response = client.post("/api/incidents/10/self-assign")

    assert response.status_code == 401
    assert response.get_json() == {"error": "Authentication required"}


def test_self_assign_forbidden_role_403(client, monkeypatch):
    _login_session(client, user_id=42, role="STUDENT")

    def fake_assign(*args, **kwargs):
        raise ForbiddenZoneError("Only officers and administrators can self-assign incidents")

    monkeypatch.setattr("app.routes.assignments.self_assign_incident", fake_assign)

    response = client.post("/api/incidents/10/self-assign")

    assert response.status_code == 403
    assert "officers" in response.get_json()["error"]


def test_self_assign_zone_mismatch_403(client, monkeypatch):
    _login_session(client, user_id=7, role="OFFICER")

    def fake_assign(*args, **kwargs):
        raise ForbiddenZoneError("Officer active zone does not match the incident zone")

    monkeypatch.setattr("app.routes.assignments.self_assign_incident", fake_assign)

    response = client.post("/api/incidents/10/self-assign")

    assert response.status_code == 403
    assert "zone" in response.get_json()["error"].lower()


def test_self_assign_conflict_409(client, monkeypatch):
    _login_session(client, user_id=7, role="OFFICER")

    def fake_assign(*args, **kwargs):
        raise AssignmentConflictError("Incident already has an active assignment")

    monkeypatch.setattr("app.routes.assignments.self_assign_incident", fake_assign)

    response = client.post("/api/incidents/10/self-assign")

    assert response.status_code == 409
    assert "active assignment" in response.get_json()["error"]


def test_self_assign_missing_incident_404(client, monkeypatch):
    _login_session(client, user_id=7, role="OFFICER")

    def fake_assign(*args, **kwargs):
        raise NotFoundError("Incident not found")

    monkeypatch.setattr("app.routes.assignments.self_assign_incident", fake_assign)

    response = client.post("/api/incidents/999/self-assign")

    assert response.status_code == 404
    assert response.get_json() == {"error": "Incident not found"}


def test_self_assign_success_201(client, monkeypatch):
    _login_session(client, user_id=7, role="OFFICER")
    captured = {}

    def fake_assign(conn, *, incident_id, officer_id, officer_role):
        captured["incident_id"] = incident_id
        captured["officer_id"] = officer_id
        captured["officer_role"] = officer_role
        return AssignmentResult(
            assignment_id=55,
            incident_id=incident_id,
            officer_id=officer_id,
            status="ACTIVE",
        )

    monkeypatch.setattr("app.routes.assignments.self_assign_incident", fake_assign)

    response = client.post("/api/incidents/10/self-assign")

    assert response.status_code == 201
    assert response.get_json() == {
        "assignment_id": 55,
        "incident_id": 10,
        "officer_id": 7,
        "status": "ACTIVE",
    }
    assert captured == {
        "incident_id": 10,
        "officer_id": 7,
        "officer_role": "OFFICER",
    }


@pytest.mark.parametrize(
    "path", ["release", "resolve"]
)
def test_assignment_transition_requires_authentication(client, path):
    response = client.post(f"/api/incidents/10/{path}")

    assert response.status_code == 401
    assert response.get_json() == {"error": "Authentication required"}


@pytest.mark.parametrize(
    ("path", "service_name", "assignment_status", "workflow_status"),
    [
        ("release", "release_assignment", "RELEASED", "OPEN"),
        ("resolve", "resolve_assignment", "COMPLETED", "RESOLVED"),
    ],
)
def test_assignment_transition_maps_forbidden_to_403(
    client, monkeypatch, path, service_name, assignment_status, workflow_status
):
    _login_session(client, user_id=42, role="STUDENT")

    def forbidden(*args, **kwargs):
        raise ForbiddenZoneError("Only the assigned officer can update this assignment")

    monkeypatch.setattr(f"app.routes.assignments.{service_name}", forbidden)

    response = client.post(f"/api/incidents/10/{path}")

    assert response.status_code == 403


@pytest.mark.parametrize(
    ("path", "service_name", "assignment_status", "workflow_status"),
    [
        ("release", "release_assignment", "RELEASED", "OPEN"),
        ("resolve", "resolve_assignment", "COMPLETED", "RESOLVED"),
    ],
)
def test_assignment_transition_maps_conflict_to_409(
    client, monkeypatch, path, service_name, assignment_status, workflow_status
):
    _login_session(client, user_id=7, role="OFFICER")

    def conflict(*args, **kwargs):
        raise AssignmentConflictError("Incident does not have an active assignment")

    monkeypatch.setattr(f"app.routes.assignments.{service_name}", conflict)

    response = client.post(f"/api/incidents/10/{path}")

    assert response.status_code == 409


@pytest.mark.parametrize(
    ("path", "service_name", "assignment_status", "workflow_status"),
    [
        ("release", "release_assignment", "RELEASED", "OPEN"),
        ("resolve", "resolve_assignment", "COMPLETED", "RESOLVED"),
    ],
)
def test_assignment_transition_returns_200(
    client, monkeypatch, path, service_name, assignment_status, workflow_status
):
    _login_session(client, user_id=7, role="OFFICER")

    def transition(_conn, *, incident_id, actor_user_id, actor_role):
        return AssignmentTransitionResult(
            assignment_id=55,
            incident_id=incident_id,
            officer_id=actor_user_id,
            status=assignment_status,
            workflow_status=workflow_status,
        )

    monkeypatch.setattr(f"app.routes.assignments.{service_name}", transition)

    response = client.post(f"/api/incidents/10/{path}")

    assert response.status_code == 200
    assert response.get_json() == {
        "assignment_id": 55,
        "incident_id": 10,
        "officer_id": 7,
        "status": assignment_status,
        "workflow_status": workflow_status,
    }
