from urllib.parse import parse_qs, urlsplit

import pytest


@pytest.mark.parametrize(
    "path",
    ["/officer/queue", "/officer/map", "/portal"],
)
def test_unauthenticated_pages_redirect_to_login(client, path):
    response = client.get(path)

    assert response.status_code == 302
    location = urlsplit(response.headers["Location"])
    assert location.path == "/auth/login"
    assert parse_qs(location.query)["next"] == [path]


def test_authenticated_non_officer_gets_forbidden_on_officer_page(client):
    with client.session_transaction() as session:
        session["user_id"] = 1
        session["role"] = "STUDENT"

    response = client.get("/officer/queue")

    assert response.status_code == 403
    assert response.get_json() == {"error": "Forbidden for current role."}


@pytest.mark.parametrize(
    "headers",
    [
        {"Accept": "application/json"},
        {"X-Requested-With": "XMLHttpRequest"},
    ],
)
def test_unauthenticated_api_style_page_requests_return_json_401(client, headers):
    response = client.get("/officer/queue", headers=headers)

    assert response.status_code == 401
    assert response.get_json() == {"error": "Authentication required"}
