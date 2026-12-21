import pytest
from flask import jsonify

from app import create_app
from app.config import Config
from app.security import roles_required


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret-key"


@pytest.fixture()
def app():
    application = create_app(TestConfig)

    @application.get("/rbac-test/officer/queue")
    @roles_required("OFFICER", "ADMIN")
    def officer_queue():
        return "Officer Queue", 200

    @application.get("/admin/users")
    @roles_required("ADMIN")
    def admin_users():
        return "Admin Users", 200

    @application.get("/api/v1/audit-logs")
    @roles_required("ADMIN")
    def api_audit_logs():
        return jsonify({"logs": []}), 200

    return application


@pytest.fixture()
def client(app):
    return app.test_client()


def login_session(client, user_id: int, role: str):
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["role"] = role


def test_unauthenticated_request_returns_401(client):
    res = client.get("/rbac-test/officer/queue")
    assert res.status_code == 401


def test_unauthenticated_api_request_returns_json_401(client):
    res = client.get("/api/v1/audit-logs")
    assert res.status_code == 401
    assert res.get_json() == {"error": "Authentication required"}


@pytest.mark.parametrize("role", ["STUDENT", "STAFF"])
def test_student_and_staff_cannot_access_officer_queue(client, role):
    login_session(client, user_id=10, role=role)
    res = client.get("/rbac-test/officer/queue")
    assert res.status_code == 403


def test_officer_can_access_officer_queue_but_not_admin_users(client):
    login_session(client, user_id=20, role="OFFICER")

    queue_res = client.get("/rbac-test/officer/queue")
    assert queue_res.status_code == 200

    admin_res = client.get("/admin/users")
    assert admin_res.status_code == 403


def test_admin_can_access_privileged_html_and_api_routes(client):
    login_session(client, user_id=1, role="ADMIN")

    assert client.get("/rbac-test/officer/queue").status_code == 200
    assert client.get("/admin/users").status_code == 200

    api_res = client.get("/api/v1/audit-logs")
    assert api_res.status_code == 200
    assert api_res.get_json() == {"logs": []}


def test_role_check_is_case_insensitive(client):
    login_session(client, user_id=21, role="officer")
    res = client.get("/rbac-test/officer/queue")
    assert res.status_code == 200
