from flask import url_for
import pytest


def _set_session_user(client, *, user_id: int, role: str) -> None:
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["role"] = role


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
