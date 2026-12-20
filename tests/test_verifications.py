import pytest

from app import create_app
from app.config import Config
from app.services.verification_service import (
    VerificationConflictError,
    VerificationResult,
)


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-verifications-secret-key"


@pytest.fixture
def client(monkeypatch):
    app = create_app(TestConfig)
    monkeypatch.setattr("app.routes.verifications.get_db", lambda: None)
    return app.test_client()


def _login(client, user_id=7, role="OFFICER"):
    with client.session_transaction() as session:
        session["user_id"] = user_id
        session["role"] = role


@pytest.mark.parametrize(
    "path",
    ["/api/incidents/10/verify", "/api/incidents/10/reject"],
)
def test_review_routes_require_authentication(client, path):
    response = client.post(path, json={})

    assert response.status_code == 401
    assert response.get_json() == {"error": "Authentication required"}


@pytest.mark.parametrize(
    "path",
    ["/api/incidents/10/verify", "/api/incidents/10/reject"],
)
def test_review_routes_reject_unprivileged_roles(client, path):
    _login(client, role="STUDENT")
    response = client.post(path, json={"reason": "Not authorized"})

    assert response.status_code == 403
    assert response.get_json() == {"error": "Insufficient permissions"}


def test_verify_route_returns_verification_result(client, monkeypatch):
    _login(client, role="OFFICER")
    captured = {}

    def fake_verify(conn, **kwargs):
        captured.update(kwargs)
        return VerificationResult(
            incident_id=10,
            previous_status="UNVERIFIED",
            status="VERIFIED",
            workflow_status="OPEN",
            verified_by=7,
            reason="Confirmed",
        )

    monkeypatch.setattr("app.routes.verifications.verify_incident", fake_verify)

    response = client.post(
        "/api/incidents/10/verify",
        json={"notes": " Confirmed "},
    )

    assert response.status_code == 200
    assert response.get_json()["incident"]["status"] == "VERIFIED"
    assert captured == {
        "incident_id": 10,
        "actor_user_id": 7,
        "actor_role": "OFFICER",
        "notes": " Confirmed ",
    }


def test_reject_route_requires_reason(client):
    _login(client, role="ADMIN")

    response = client.post("/api/incidents/10/reject", json={})

    assert response.status_code == 400
    assert response.get_json() == {"error": "A rejection reason is required"}


def test_review_route_maps_conflicts_to_409(client, monkeypatch):
    _login(client, role="ADMIN")

    def fake_verify(conn, **kwargs):
        raise VerificationConflictError("Incident is already VERIFIED")

    monkeypatch.setattr("app.routes.verifications.verify_incident", fake_verify)

    response = client.post("/api/incidents/10/verify", json={})

    assert response.status_code == 409
    assert response.get_json() == {"error": "Incident is already VERIFIED"}
