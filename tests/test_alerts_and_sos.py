import pytest


@pytest.fixture()
def enable_csrf(app):
    previous = app.config.get("CSRF_ENABLED")
    app.config["CSRF_ENABLED"] = True
    try:
        yield
    finally:
        app.config["CSRF_ENABLED"] = previous


def _login_session(client, email: str, password: str) -> None:
    resp = client.post(
        "/auth/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code in (200, 302), resp.get_data(as_text=True)


def _csrf_headers(client) -> dict[str, str]:
    with client.session_transaction() as sess:
        token = sess["csrf_token"]
    return {"X-CSRF-Token": token}


def _seed_role_session(client, role: str, token: str = "alerts-test-token") -> None:
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["role"] = role
        sess["csrf_token"] = token


@pytest.fixture()
def cleanup_alerts(db_conn):
    created_ids: list[int] = []
    yield created_ids
    if not created_ids:
        return

    id_strs = [str(alert_id) for alert_id in created_ids]
    with db_conn.cursor() as cur:
        cur.execute(
            """
            DELETE FROM public.audit_logs
            WHERE entity_type = 'ALERT' AND entity_id = ANY(%s)
            """,
            (id_strs,),
        )
        cur.execute(
            "DELETE FROM public.alerts WHERE alert_id = ANY(%s)",
            (created_ids,),
        )
    db_conn.commit()


def test_alerts_list_and_student_publish_forbidden(client, student_user):
    list_resp = client.get("/api/alerts/")
    assert list_resp.status_code == 200
    assert "alerts" in list_resp.get_json()

    _login_session(client, student_user["email"], student_user["password"])
    pub_resp = client.post(
        "/api/alerts/",
        json={
            "incident_id": 1,
            "title": "Unauthorized alert",
            "message": "Should be blocked",
            "severity": "HIGH",
        },
    )
    assert pub_resp.status_code == 403


def test_officer_publish_alert_requires_verified_and_audits(
    client,
    db_conn,
    officer_user,
    officer_profile,
    cleanup_incident,
    cleanup_alerts,
):
    _login_session(client, officer_user["email"], officer_user["password"])

    create_resp = client.post(
        "/incidents",
        json={
            "title": "Alert gate incident",
            "description": "Verify 409 before verification and 201 after",
            "campus_id": 1,
            "zone_id": 1,
            "category_id": 1,
        },
    )
    assert create_resp.status_code in (200, 201), create_resp.get_data(as_text=True)
    incident_id = int(create_resp.get_json()["incident_id"])
    cleanup_incident.append(incident_id)

    blocked = client.post(
        "/api/alerts/",
        json={
            "incident_id": incident_id,
            "title": "Premature alert",
            "message": "Not verified yet",
            "severity": "MEDIUM",
        },
    )
    assert blocked.status_code == 409

    verify_resp = client.post(f"/api/incidents/{incident_id}/verify")
    assert verify_resp.status_code == 200

    published = client.post(
        "/api/alerts/",
        json={
            "incident_id": incident_id,
            "title": "Verified campus alert",
            "message": "Active advisory in zone 1",
            "severity": "HIGH",
        },
    )
    assert published.status_code == 201, published.get_data(as_text=True)
    alert = published.get_json()["alert"]
    cleanup_alerts.append(int(alert["alert_id"]))

    list_resp = client.get("/api/alerts/")
    assert any(
        row["alert_id"] == alert["alert_id"]
        for row in list_resp.get_json()["alerts"]
    )

    filtered_resp = client.get("/api/alerts/?campus_id=1&zone_id=1")
    assert filtered_resp.status_code == 200
    filtered_alerts = filtered_resp.get_json()["alerts"]
    assert any(row["alert_id"] == alert["alert_id"] for row in filtered_alerts)
    assert all(
        row["campus_id"] == 1 and row["zone_id"] == 1
        for row in filtered_alerts
    )

    for invalid_filter in ("campus_id=abc", "campus_id=0", "zone_id=-1"):
        invalid_resp = client.get(f"/api/alerts/?{invalid_filter}")
        assert invalid_resp.status_code == 200
        assert invalid_resp.get_json() == {"alerts": []}

    campus_filtered = client.get("/api/alerts/?campus_id=1")
    assert campus_filtered.status_code == 200
    assert all(row["campus_id"] == 1 for row in campus_filtered.get_json()["alerts"])

    zone_filtered = client.get("/api/alerts/?zone_id=1")
    assert zone_filtered.status_code == 200
    assert all(row["zone_id"] == 1 for row in zone_filtered.get_json()["alerts"])

    no_match = client.get("/api/alerts/?campus_id=999999&zone_id=999999")
    assert no_match.status_code == 200
    assert no_match.get_json() == {"alerts": []}

    with db_conn.cursor() as cur:
        cur.execute(
            """
            SELECT action
            FROM public.audit_logs
            WHERE entity_type = 'ALERT' AND entity_id = %s AND actor_id = %s
            """,
            (str(alert["alert_id"]), officer_user["user_id"]),
        )
        actions = [row["action"] for row in cur.fetchall()]
    assert "ALERT_PUBLISHED" in actions


@pytest.mark.parametrize(
    ("role", "expected_status"),
    [
        (None, 401),
        ("STUDENT", 403),
        ("STAFF", 403),
        ("OFFICER", 400),
        ("ADMIN", 400),
    ],
)
def test_alert_publishing_rbac_with_csrf_enabled(
    client, enable_csrf, role, expected_status
):
    headers = {}
    if role is not None:
        _seed_role_session(client, role)
        headers = _csrf_headers(client)

    response = client.post("/api/alerts/", json={}, headers=headers)

    assert response.status_code == expected_status, response.get_data(as_text=True)


def test_sos_submission_and_queue_priority(
    client,
    student_user,
    officer_user,
    officer_profile,
    cleanup_incident,
    enable_csrf,
):
    sos_payload = {
        "title": "Urgent SOS",
        "description": "Immediate assistance requested",
        "campus_id": 1,
        "zone_id": 1,
        "category_id": 1,
    }
    unauthenticated = client.post("/incidents/sos", json=sos_payload)
    assert unauthenticated.status_code == 401

    _login_session(client, student_user["email"], student_user["password"])

    missing_token = client.post("/incidents/sos", json=sos_payload)
    assert missing_token.status_code == 403
    student_headers = _csrf_headers(client)

    normal = client.post(
        "/incidents",
        json={
            "title": "Standard report",
            "description": "Normal priority",
            "campus_id": 1,
            "zone_id": 1,
            "category_id": 1,
        },
        headers=student_headers,
    )
    assert normal.status_code in (200, 201), normal.get_data(as_text=True)
    normal_id = int(normal.get_json()["incident_id"])
    cleanup_incident.append(normal_id)

    sos = client.post("/incidents/sos", json=sos_payload, headers=student_headers)
    assert sos.status_code == 201, sos.get_data(as_text=True)
    sos_body = sos.get_json()
    assert sos_body["is_sos"] is True
    assert "disclaimer" in sos_body
    sos_id = int(sos_body["incident_id"])
    cleanup_incident.append(sos_id)

    client.post("/auth/logout", headers=student_headers)
    _login_session(client, officer_user["email"], officer_user["password"])

    queue = client.get(
        "/incidents/queue",
        query_string={"campus_id": 1, "zone_id": 1},
    )
    assert queue.status_code == 200
    ids = [row["incident_id"] for row in queue.get_json()["queue"]]
    assert sos_id in ids and normal_id in ids
    assert ids.index(sos_id) < ids.index(normal_id)

    officer_headers = _csrf_headers(client)
    for incident_id in (normal_id, sos_id):
        verify_response = client.post(
            f"/api/incidents/{incident_id}/verify",
            headers=officer_headers,
        )
        assert verify_response.status_code == 200, verify_response.get_data(as_text=True)

    map_response = client.get("/incidents/map")
    assert map_response.status_code == 200
    map_ids = [row["incident_id"] for row in map_response.get_json()["incidents"]]
    assert sos_id in map_ids and normal_id in map_ids
    assert map_ids.index(sos_id) < map_ids.index(normal_id)
