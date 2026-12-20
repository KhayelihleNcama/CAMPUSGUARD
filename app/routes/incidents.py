from flask import Blueprint, current_app, jsonify, request, session
from collections.abc import Mapping
import psycopg

from app.extensions import get_db
from app.security import roles_required
from app.services.audit_service import record_audit_event
from app.services.verification_service import (
    VerificationError,
    reject_incident as reject_incident_service,
    serialize_verification_error,
    verify_incident as verify_incident_service,
)

incidents_bp = Blueprint("incidents", __name__, url_prefix="/incidents")

VALID_VERIFICATION_DECISIONS = {"VERIFIED", "REJECTED"}
REPORTER_ROLES = ("STUDENT", "STAFF", "OFFICER", "ADMIN")
VERIFIER_ROLES = ("OFFICER", "ADMIN")


def _payload() -> dict:
    if request.is_json:
        value = request.get_json(silent=True)
        return dict(value) if isinstance(value, Mapping) else {}
    return request.form.to_dict(flat=True)


def _client_ip() -> str | None:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def _record_audit(conn, actor_id: int | None, action: str, entity_id: str, metadata: dict):
    record_audit_event(
        conn,
        actor_id=actor_id,
        action=action,
        entity_type="INCIDENT",
        entity_id=entity_id,
        metadata=metadata,
        ip_address=_client_ip(),
    )


def _create_incident(conn, reporter_id: int, payload: dict, is_sos: bool):
    try:
        campus_id = int(payload["campus_id"])
        zone_id = int(payload["zone_id"])
        category_id = int(payload["category_id"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("campus_id, zone_id, and category_id must be valid integers.") from exc

    title = (payload.get("title") or ("Emergency SOS Request" if is_sos else "")).strip()
    description = (payload.get("description") or "").strip()

    if len(title) < 3:
        raise ValueError("Title must be at least 3 characters.")
    if len(description) < 5:
        raise ValueError("Description must be at least 5 characters.")

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT z.zone_id
            FROM zones z
            JOIN campuses c ON c.campus_id = z.campus_id
            WHERE z.zone_id = %s
              AND z.campus_id = %s
              AND z.is_active = TRUE
              AND c.is_active = TRUE
            """,
            (zone_id, campus_id),
        )
        if cur.fetchone() is None:
            raise LookupError("Selected campus or zone is invalid or inactive.")

        cur.execute(
            """
            SELECT category_id
            FROM incident_categories
            WHERE category_id = %s AND is_active = TRUE
            """,
            (category_id,),
        )
        if cur.fetchone() is None:
            raise LookupError("Selected incident category is invalid or inactive.")

        cur.execute(
            """
            INSERT INTO incidents (
                reporter_id, campus_id, zone_id, category_id,
                title, description, is_sos, verification_status, workflow_status
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'UNVERIFIED', 'OPEN')
            RETURNING incident_id, campus_id, zone_id, category_id, title,
                      is_sos, verification_status, workflow_status, created_at
            """,
            (reporter_id, campus_id, zone_id, category_id, title, description, is_sos),
        )
        incident = cur.fetchone()

        notifications_queued = 0
        if is_sos:
            # Target active officers in the same zone first; fall back to campus officers.
            cur.execute(
                """
                SELECT op.user_id
                FROM officer_profiles op
                JOIN users u ON u.user_id = op.user_id
                WHERE u.role = 'OFFICER'
                  AND u.account_status = 'ACTIVE'
                  AND op.availability_status = 'AVAILABLE'
                  AND op.active_campus_id = %s
                  AND (op.active_zone_id = %s OR op.active_zone_id IS NULL)
                """,
                (campus_id, zone_id),
            )
            recipients = [row["user_id"] for row in cur.fetchall()]
            if not recipients:
                cur.execute(
                    """
                    SELECT user_id
                    FROM users
                    WHERE role IN ('OFFICER', 'ADMIN') AND account_status = 'ACTIVE'
                    """
                )
                recipients = [row["user_id"] for row in cur.fetchall()]

            for recipient_id in recipients:
                cur.execute(
                    """
                    INSERT INTO notifications (incident_id, recipient_id, channel, delivery_status)
                    VALUES (%s, %s, 'IN_APP', 'PENDING')
                    """,
                    (incident["incident_id"], recipient_id),
                )
                notifications_queued += 1

        _record_audit(
            conn,
            actor_id=reporter_id,
            action="SOS_SUBMITTED" if is_sos else "INCIDENT_SUBMITTED",
            entity_id=str(incident["incident_id"]),
            metadata={
                "campus_id": campus_id,
                "zone_id": zone_id,
                "is_sos": is_sos,
                "notifications_queued": notifications_queued,
            },
        )

    return incident, notifications_queued


@incidents_bp.post("")
@roles_required(*REPORTER_ROLES)
def submit_incident():
    payload = _payload()
    reporter_id = session["user_id"]
    conn = get_db(current_app)

    try:
        with conn.transaction():
            incident, _ = _create_incident(conn, reporter_id=reporter_id, payload=payload, is_sos=False)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404

    return jsonify(
        {
            "incident_id": incident["incident_id"],
            "verification_status": incident["verification_status"],
            "workflow_status": incident["workflow_status"],
            "is_sos": incident["is_sos"],
        }
    ), 201


@incidents_bp.post("/sos")
@roles_required(*REPORTER_ROLES)
def submit_sos():
    payload = _payload()
    reporter_id = session["user_id"]
    conn = get_db(current_app)

    try:
        with conn.transaction():
            incident, queued = _create_incident(conn, reporter_id=reporter_id, payload=payload, is_sos=True)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404

    return jsonify(
        {
            "incident_id": incident["incident_id"],
            "is_sos": True,
            "verification_status": incident["verification_status"],
            "notifications_queued": queued,
            "disclaimer": "SOS supplements—not replaces—official emergency services.",
        }
    ), 201


@incidents_bp.get("/mine")
@roles_required(*REPORTER_ROLES)
def my_incidents():
    user_id = session["user_id"]
    conn = get_db(current_app)
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT incident_id, campus_id, zone_id, category_id, title,
                   is_sos, verification_status, workflow_status, created_at
            FROM incidents
            WHERE reporter_id = %s
            ORDER BY created_at DESC
            """,
            (user_id,),
        )
        rows = cur.fetchall()
    return jsonify({"incidents": rows}), 200


@incidents_bp.get("/map")
@roles_required(*REPORTER_ROLES)
def verified_map_incidents():
    # POPIA gate: expose only VERIFIED incidents and omit reporter_id.
    conn = get_db(current_app)
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT i.incident_id, i.campus_id, i.zone_id, c.name AS category_name,
                   i.title, i.is_sos, i.workflow_status, i.created_at
            FROM incidents i
            JOIN incident_categories c ON c.category_id = i.category_id
            WHERE i.verification_status = 'VERIFIED'
              AND i.workflow_status IN ('OPEN', 'ASSIGNED', 'IN_PROGRESS')
            ORDER BY i.is_sos DESC, i.created_at DESC
            """
        )
        rows = cur.fetchall()
    return jsonify({"incidents": rows}), 200


@incidents_bp.get("/queue")
@roles_required(*VERIFIER_ROLES)
def verification_queue():
    campus_id = request.args.get("campus_id", type=int)
    zone_id = request.args.get("zone_id", type=int)

    sql = """
        SELECT i.incident_id, i.campus_id, i.zone_id, i.category_id, i.title,
               i.description, i.is_sos, i.verification_status, i.workflow_status, i.created_at
        FROM incidents i
        WHERE i.verification_status = 'UNVERIFIED'
    """
    params = []
    if campus_id is not None:
        sql += " AND i.campus_id = %s"
        params.append(campus_id)
    if zone_id is not None:
        sql += " AND i.zone_id = %s"
        params.append(zone_id)
    sql += " ORDER BY i.is_sos DESC, i.created_at ASC"

    conn = get_db(current_app)
    with conn.cursor() as cur:
        cur.execute(sql, params)
        rows = cur.fetchall()
    return jsonify({"queue": rows}), 200


@incidents_bp.post("/<int:incident_id>/verify")
@roles_required(*VERIFIER_ROLES)
def verify_incident(incident_id: int):
    payload = _payload()
    decision_value = payload.get("decision")
    decision = decision_value.strip().upper() if isinstance(decision_value, str) else ""
    notes_value = payload.get("notes")
    if notes_value is not None and not isinstance(notes_value, str):
        return jsonify({"error": "notes must be a string."}), 400
    notes = notes_value.strip() if isinstance(notes_value, str) else None
    notes = notes or None
    verifier_id = session["user_id"]

    if decision not in VALID_VERIFICATION_DECISIONS:
        return jsonify({"error": "decision must be VERIFIED or REJECTED."}), 400

    try:
        conn = get_db(current_app)
        result = (
            verify_incident_service(
                conn,
                incident_id=incident_id,
                actor_user_id=verifier_id,
                actor_role=session.get("role") or "",
                notes=notes,
            )
            if decision == "VERIFIED"
            else reject_incident_service(
                conn,
                incident_id=incident_id,
                actor_user_id=verifier_id,
                actor_role=session.get("role") or "",
                reason=notes or "",
            )
        )
    except VerificationError as exc:
        body, status = serialize_verification_error(exc)
        return jsonify(body), status
    except psycopg.Error:
        current_app.logger.exception("Database connection error while reviewing incident")
        return jsonify(
            {"error": "Database error while updating incident verification status"}
        ), 500

    return jsonify(
        {
            "incident_id": result.incident_id,
            "verification_status": result.status,
            "workflow_status": result.workflow_status,
        }
    ), 200
