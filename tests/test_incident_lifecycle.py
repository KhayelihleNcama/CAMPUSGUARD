import pytest


def _login_session(client, email: str, password: str) -> None:
    resp = client.post(
        "/auth/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code in (200, 302), resp.get_data(as_text=True)


def _create_and_verify_incident(client, created_ids: list[int]) -> int:
    payload = {
        "title": "Pytest lifecycle incident",
        "description": "Validate self-assign, release, 409, and resolve",
        "campus_id": 1,
        "zone_id": 1,
        "category_id": 1,
    }
    create_resp = client.post("/incidents", json=payload)
    assert create_resp.status_code in (200, 201), create_resp.get_data(as_text=True)
    incident_id = int(create_resp.get_json()["incident_id"])
    created_ids.append(incident_id)

    verify_resp = client.post(
        f"/api/incidents/{incident_id}/verify",
        json={"decision": "VERIFIED"},
    )
    assert verify_resp.status_code == 200, verify_resp.get_data(as_text=True)
    assert verify_resp.get_json()["incident"]["status"] == "VERIFIED"
    return incident_id


@pytest.fixture()
def cleanup_incident(db_conn):
    created_ids: list[int] = []
    yield created_ids
    if not created_ids:
        return

    with db_conn.cursor() as cur:
        cur.execute(
            """
            DELETE FROM public.audit_logs
            WHERE entity_type = 'INCIDENT' AND entity_id = ANY(%s)
            """,
            ([str(incident_id) for incident_id in created_ids],),
        )
        cur.execute(
            "DELETE FROM public.incident_assignments WHERE incident_id = ANY(%s)",
            (created_ids,),
        )
        cur.execute(
            "DELETE FROM public.incidents WHERE incident_id = ANY(%s)",
            (created_ids,),
        )
    db_conn.commit()


def test_officer_incident_lifecycle_and_duplicate_409(
    client,
    db_conn,
    officer_user,
    officer_profile,
    cleanup_incident,
):
    _login_session(client, officer_user["email"], officer_user["password"])

    incident_id = _create_and_verify_incident(client, cleanup_incident)

    assign_resp = client.post(f"/api/incidents/{incident_id}/self-assign")
    assert assign_resp.status_code == 201, assign_resp.get_data(as_text=True)

    dup_assign_resp = client.post(f"/api/incidents/{incident_id}/self-assign")
    assert dup_assign_resp.status_code == 409, dup_assign_resp.get_data(as_text=True)

    release_resp = client.post(f"/api/incidents/{incident_id}/release")
    assert release_resp.status_code == 200, release_resp.get_data(as_text=True)

    dup_release_resp = client.post(f"/api/incidents/{incident_id}/release")
    assert dup_release_resp.status_code == 409, dup_release_resp.get_data(as_text=True)

    reassign_resp = client.post(f"/api/incidents/{incident_id}/self-assign")
    assert reassign_resp.status_code == 201, reassign_resp.get_data(as_text=True)

    resolve_resp = client.post(
        f"/api/incidents/{incident_id}/resolve",
        json={"notes": "Resolved in automated pytest lifecycle check"},
    )
    assert resolve_resp.status_code == 200, resolve_resp.get_data(as_text=True)
    assert resolve_resp.get_json()["workflow_status"] == "RESOLVED"

    dup_resolve_resp = client.post(
        f"/api/incidents/{incident_id}/resolve",
        json={"notes": "Duplicate resolve attempt"},
    )
    assert dup_resolve_resp.status_code == 409, dup_resolve_resp.get_data(as_text=True)

    with db_conn.cursor() as cur:
        cur.execute(
            """
            SELECT action
            FROM public.audit_logs
            WHERE entity_type = 'INCIDENT'
              AND entity_id = %s
              AND actor_id = %s
            ORDER BY audit_id ASC
            """,
            (str(incident_id), officer_user["user_id"]),
        )
        actions = [row["action"] for row in cur.fetchall()]

    assert "INCIDENT_VERIFIED" in actions
    assert "INCIDENT_SELF_ASSIGNED" in actions
    assert "INCIDENT_ASSIGNMENT_RELEASED" in actions
    assert "INCIDENT_ASSIGNMENT_RESOLVED" in actions


def test_student_forbidden_on_lifecycle_endpoints(
    client,
    student_user,
    officer_user,
    officer_profile,
    cleanup_incident,
):
    _login_session(client, officer_user["email"], officer_user["password"])
    incident_id = _create_and_verify_incident(client, cleanup_incident)
    client.post("/auth/logout")

    _login_session(client, student_user["email"], student_user["password"])
    for path in (
        f"/api/incidents/{incident_id}/self-assign",
        f"/api/incidents/{incident_id}/release",
        f"/api/incidents/{incident_id}/resolve",
    ):
        resp = client.post(path, json={"notes": "Unauthorized attempt"})
        assert resp.status_code == 403, f"{path} returned {resp.status_code}"
