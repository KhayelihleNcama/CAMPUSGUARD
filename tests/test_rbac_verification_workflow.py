import pytest


def _login(client, email: str, password: str = "TestPass123!") -> None:
    resp = client.post(
        "/auth/login",
        data={"email": email, "password": password},
        follow_redirects=True,
    )
    assert resp.status_code == 200


def _create_incident(client, title: str = "Pytest RBAC incident") -> int:
    resp = client.post(
        "/incidents",
        json={
            "title": title,
            "description": "Automated regression test incident",
            "campus_id": 1,
            "zone_id": 1,
            "category_id": 1,
        },
    )
    assert resp.status_code in (200, 201), resp.get_data(as_text=True)
    body = resp.get_json()
    incident_id = body.get("incident_id") or body.get("id")
    assert incident_id is not None
    return int(incident_id)


def _fetch_incident_statuses(conn, incident_id: int) -> tuple[str, str]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT verification_status, workflow_status
            FROM public.incidents
            WHERE incident_id = %s
            """,
            (incident_id,),
        )
        row = cur.fetchone()
    assert row is not None
    return row["verification_status"], row["workflow_status"]


def _fetch_audit_actions(conn, entity_id: int, action: str) -> list[dict]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT audit_id, actor_id, action, entity_type, entity_id, metadata_json
            FROM public.audit_logs
            WHERE entity_type = 'INCIDENT'
              AND entity_id = %s
              AND action = %s
            ORDER BY audit_id ASC
            """,
            (str(entity_id), action),
        )
        return list(cur.fetchall())


@pytest.mark.parametrize("endpoint_suffix,payload", [
    ("verify", {"notes": "student should fail"}),
    ("reject", {"reason": "student should fail"}),
])
def test_student_forbidden_on_verification_routes(
    client, student_user, officer_user, db_conn, endpoint_suffix, payload
):
    _login(client, officer_user["email"])
    incident_id = _create_incident(client, title=f"RBAC guard {endpoint_suffix}")
    client.post("/auth/logout")

    _login(client, student_user["email"])
    resp = client.post(f"/api/incidents/{incident_id}/{endpoint_suffix}", json=payload)
    assert resp.status_code == 403

    verification_status, workflow_status = _fetch_incident_statuses(db_conn, incident_id)
    assert verification_status == "UNVERIFIED"
    assert workflow_status != "CLOSED"

    audits = _fetch_audit_actions(db_conn, incident_id, "INCIDENT_VERIFIED")
    audits += _fetch_audit_actions(db_conn, incident_id, "INCIDENT_REJECTED")
    assert audits == []


def test_officer_verify_and_duplicate_409_with_audit_log(
    client, officer_user, db_conn
):
    _login(client, officer_user["email"])
    incident_id = _create_incident(client, title="Pytest verify flow")

    first = client.post(
        f"/api/incidents/{incident_id}/verify",
        json={"notes": "officer verify"},
    )
    assert first.status_code == 200

    verification_status, _ = _fetch_incident_statuses(db_conn, incident_id)
    assert verification_status == "VERIFIED"

    duplicate = client.post(
        f"/api/incidents/{incident_id}/verify",
        json={"notes": "duplicate verify"},
    )
    assert duplicate.status_code == 409

    audits = _fetch_audit_actions(db_conn, incident_id, "INCIDENT_VERIFIED")
    assert len(audits) == 1
    assert audits[0]["actor_id"] == officer_user["user_id"]


def test_officer_reject_and_duplicate_409_with_audit_log(
    client, officer_user, db_conn
):
    _login(client, officer_user["email"])
    incident_id = _create_incident(client, title="Pytest reject flow")

    first = client.post(
        f"/api/incidents/{incident_id}/reject",
        json={"reason": "Insufficient evidence"},
    )
    assert first.status_code == 200

    verification_status, workflow_status = _fetch_incident_statuses(db_conn, incident_id)
    assert verification_status == "REJECTED"
    assert workflow_status == "CLOSED"

    duplicate = client.post(
        f"/api/incidents/{incident_id}/reject",
        json={"reason": "duplicate reject"},
    )
    assert duplicate.status_code == 409

    audits = _fetch_audit_actions(db_conn, incident_id, "INCIDENT_REJECTED")
    assert len(audits) == 1
    assert audits[0]["actor_id"] == officer_user["user_id"]
_login(client, officer_user["email"], officer_user["password"])
_login(client, student_user["email"], student_user["password"])
