from flask import url_for
import pytest


FORBIDDEN_MAP_KEYS = {
    "reporter_id",
    "reporter_email",
    "user_id",
    "email",
    "phone",
    "student_number",
    "id_number",
    "ip_address",
    "published_by",
}


def _set_session_user(client, *, user_id: int, role: str) -> None:
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["role"] = role


def _collect_keys(obj) -> set[str]:
    keys = set()
    if isinstance(obj, dict):
        keys.update(obj.keys())
        for value in obj.values():
            keys.update(_collect_keys(value))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_collect_keys(item))
    return keys


@pytest.mark.parametrize(
    "path",
    [
        "/officer/queue",
        "/officer/map",
        "/portal",
    ],
)
def test_anonymous_page_requests_redirect_to_login(app, client, path):
    with app.test_request_context():
        expected_login_path = url_for("auth.login")

    resp = client.get(path, follow_redirects=False)
    assert resp.status_code == 302
    location = resp.headers.get("Location", "")
    assert expected_login_path in location
    assert f"next={path}" in location


@pytest.mark.parametrize(
    "path",
    [
        "/officer/queue",
        "/officer/map",
    ],
)
def test_student_forbidden_on_officer_pages(client, student_user, path):
    _set_session_user(client, user_id=student_user["user_id"], role="STUDENT")
    resp = client.get(path, follow_redirects=False)
    assert resp.status_code == 403


def test_student_can_render_portal(client, student_user):
    _set_session_user(client, user_id=student_user["user_id"], role="STUDENT")
    resp = client.get("/portal", follow_redirects=False)
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Campus Safety Portal" in html
    assert "/incidents/sos" in html


def test_map_endpoint_omits_popia_sensitive_fields(client, officer_user):
    _set_session_user(client, user_id=officer_user["user_id"], role="OFFICER")

    map_resp = client.get("/incidents/map")

    assert map_resp.status_code == 200
    leaked = _collect_keys(map_resp.get_json()) & FORBIDDEN_MAP_KEYS
    assert not leaked, f"Sensitive fields exposed on /incidents/map: {sorted(leaked)}"


@pytest.mark.parametrize(
    ("path", "expected_marker"),
    [
        ("/officer/queue", "Verification Queue"),
        ("/officer/map", "Verified Active Incidents"),
        ("/portal", "Campus Safety Portal"),
    ],
)
def test_officer_can_render_officer_and_portal_pages(
    client,
    officer_user,
    path,
    expected_marker,
):
    _set_session_user(client, user_id=officer_user["user_id"], role="OFFICER")
    resp = client.get(path, follow_redirects=False)
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert expected_marker in html
