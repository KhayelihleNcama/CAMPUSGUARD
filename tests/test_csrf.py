from contextlib import contextmanager

import pytest

from app import create_app
from app.config import Config


@pytest.fixture()
def app():
    application = create_app()
    application.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)

    def csrf_probe():
        return "", 204

    application.add_url_rule(
        "/_csrf-probe",
        endpoint="_csrf_probe",
        view_func=csrf_probe,
        methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    )
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def enable_csrf(app):
    previous = app.config.get("CSRF_ENABLED")
    app.config["CSRF_ENABLED"] = True
    try:
        yield
    finally:
        app.config["CSRF_ENABLED"] = previous


def _seed_session(
    client,
    *,
    user_id: int = 1,
    role: str = "ADMIN",
    csrf_token: str = "test-csrf-token-value",
) -> str:
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["role"] = role
        sess["csrf_token"] = csrf_token
    return csrf_token


def test_production_session_cookie_defaults():
    class ProductionConfig(Config):
        DEBUG = False
        TESTING = False
        SESSION_COOKIE_SECURE = None

    app = create_app(ProductionConfig)

    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["SESSION_COOKIE_SECURE"] is True


class _MissingIncidentCursor:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, _sql, _params=None):
        return None

    def fetchone(self):
        return None


class _MissingIncidentConnection:
    @contextmanager
    def transaction(self):
        yield

    def cursor(self):
        return _MissingIncidentCursor()


def test_base_template_exposes_session_csrf_token(client, enable_csrf):
    _seed_session(client, role="STUDENT")

    response = client.get("/portal")

    assert response.status_code == 200
    with client.session_transaction() as sess:
        token = sess["csrf_token"]
    assert f'<meta name="csrf-token" content="{token}">' in response.get_data(
        as_text=True
    )


@pytest.mark.parametrize("header_value", [None, "wrong-token-456"])
def test_csrf_post_alerts_rejects_missing_or_mismatched_token(
    client, enable_csrf, header_value
):
    _seed_session(client, csrf_token="expected-token-123")
    headers = (
        {"X-CSRF-Token": header_value}
        if header_value is not None
        else {}
    )

    response = client.post(
        "/api/alerts/",
        json={
            "incident_id": 1,
            "title": "Drill",
            "message": "Test alert",
            "severity": "LOW",
        },
        headers=headers,
        follow_redirects=False,
    )

    assert response.status_code == 403, response.get_data(as_text=True)


def test_csrf_post_alerts_matching_token_passes_csrf_hook(
    client, enable_csrf, monkeypatch
):
    token = _seed_session(client, csrf_token="valid-session-token-789")
    monkeypatch.setattr(
        "app.routes.alerts.get_db",
        lambda: _MissingIncidentConnection(),
    )

    response = client.post(
        "/api/alerts/",
        json={
            "incident_id": 1,
            "title": "Drill",
            "message": "Test alert",
            "severity": "LOW",
        },
        headers={"X-CSRF-Token": token},
        follow_redirects=False,
    )

    assert response.status_code == 404


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_csrf_verb_coverage_on_probe_route(client, enable_csrf, method):
    token = _seed_session(client, csrf_token="valid-session-token-789")

    assert client.open("/_csrf-probe", method=method).status_code == 403
    assert client.open(
        "/_csrf-probe",
        method=method,
        headers={"X-CSRF-Token": "wrong-token"},
    ).status_code == 403
    assert client.open(
        "/_csrf-probe",
        method=method,
        headers={"X-CSRF-Token": token},
    ).status_code == 204


def test_csrf_missing_session_token_is_rejected(client, enable_csrf):
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["role"] = "ADMIN"

    response = client.post(
        "/api/alerts/",
        json={"incident_id": 1, "title": "Drill", "message": "Test alert"},
        headers={"X-CSRF-Token": "any-token"},
        follow_redirects=False,
    )

    assert response.status_code == 403


def test_safe_get_does_not_require_csrf_token(client, enable_csrf):
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["role"] = "STUDENT"

    response = client.get("/_csrf-probe", follow_redirects=False)

    assert response.status_code == 204


def test_authenticated_logout_requires_csrf_and_rotates_token(
    client, enable_csrf, monkeypatch
):
    token = _seed_session(
        client,
        role="OFFICER",
        csrf_token="before-logout",
    )
    monkeypatch.setattr(
        "app.routes.auth.get_db",
        lambda _app: _MissingIncidentConnection(),
    )

    rejected = client.post("/auth/logout")
    assert rejected.status_code == 403

    response = client.post(
        "/auth/logout",
        headers={"X-CSRF-Token": token},
    )

    assert response.status_code == 302
    with client.session_transaction() as sess:
        assert "user_id" not in sess
        fresh_token = sess["csrf_token"]
        assert fresh_token != "before-logout"

    with client.session_transaction() as sess:
        sess["user_id"] = 2
        sess["role"] = "OFFICER"
    stale_token_response = client.post(
        "/_csrf-probe",
        headers={"X-CSRF-Token": token},
    )
    assert stale_token_response.status_code == 403
