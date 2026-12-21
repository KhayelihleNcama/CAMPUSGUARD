def _login_session(client, email: str, password: str) -> None:
    resp = client.post(
        "/auth/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code in (200, 302), resp.get_data(as_text=True)


def test_incident_queue_mine_and_map_rbac_and_filtering(
    client,
    officer_user,
    officer_profile,
    student_user,
    cleanup_incident,
):
    # Student can access /incidents/map (REPORTER_ROLES) and /incidents/mine
    _login_session(client, student_user["email"], student_user["password"])

    create_resp = client.post(
        "/incidents",
        json={
            "title": "Queue/map visibility test",
            "description": "Check unverified vs verified filtering",
            "campus_id": 1,
            "zone_id": 1,
            "category_id": 1,
        },
    )
    assert create_resp.status_code in (200, 201), create_resp.get_data(as_text=True)
    body = create_resp.get_json()
    incident_id = int(body["incident_id"] if "incident_id" in body else body["incident"]["incident_id"])
    cleanup_incident.append(incident_id)

    mine_resp = client.get("/incidents/mine")
    assert mine_resp.status_code == 200
    assert any(row["incident_id"] == incident_id for row in mine_resp.get_json()["incidents"])

    # Student should be forbidden from /incidents/queue
    queue_forbidden = client.get("/incidents/queue")
    assert queue_forbidden.status_code == 403

    # Map omits reporter_id and excludes UNVERIFIED incidents
    map_before = client.get("/incidents/map")
    assert map_before.status_code == 200
    map_before_rows = map_before.get_json()["incidents"]
    assert all("reporter_id" not in row for row in map_before_rows)
    assert all(row["incident_id"] != incident_id for row in map_before_rows)

    client.post("/auth/logout")

    # Officer sees unverified incident in /incidents/queue
    _login_session(client, officer_user["email"], officer_user["password"])
    queue_resp = client.get("/incidents/queue", query_string={"campus_id": 1, "zone_id": 1})
    assert queue_resp.status_code == 200
    assert any(row["incident_id"] == incident_id for row in queue_resp.get_json()["queue"])

    # After verification, it leaves /incidents/queue and appears on /incidents/map
    verify_resp = client.post(f"/api/incidents/{incident_id}/verify")
    assert verify_resp.status_code == 200

    queue_after = client.get("/incidents/queue")
    assert queue_after.status_code == 200
    assert all(row["incident_id"] != incident_id for row in queue_after.get_json()["queue"])

    map_after = client.get("/incidents/map")
    assert map_after.status_code == 200
    assert any(row["incident_id"] == incident_id for row in map_after.get_json()["incidents"])

    # Resolving removes it from active /incidents/map
    client.post(f"/api/incidents/{incident_id}/self-assign")
    resolve_resp = client.post(
        f"/api/incidents/{incident_id}/resolve",
        json={"notes": "Resolved in view test"},
    )
    assert resolve_resp.status_code == 200

    map_resolved = client.get("/incidents/map")
    assert map_resolved.status_code == 200
    assert all(row["incident_id"] != incident_id for row in map_resolved.get_json()["incidents"])
