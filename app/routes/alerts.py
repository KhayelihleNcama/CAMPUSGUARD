from collections.abc import Mapping

from flask import Blueprint, current_app, jsonify, request, session
import psycopg

from ..extensions import get_db
from ..services.audit_service import record_audit_event

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")

PUBLISHER_ROLES = {"ADMIN", "OFFICER"}
VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _client_ip() -> str | None:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def _parse_optional_positive_int(param_name: str) -> int | None:
    raw = request.args.get(param_name)
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        value = int(cleaned)
    except ValueError:
        return None
    return value if value > 0 else None


@alerts_bp.get("/")
def list_alerts():
    """Return campus-wide alerts, optionally filtered by campus and zone."""
    campus_id = _parse_optional_positive_int("campus_id")
    zone_id = _parse_optional_positive_int("zone_id")

    if (request.args.get("campus_id") is not None and campus_id is None) or (
        request.args.get("zone_id") is not None and zone_id is None
    ):
        return jsonify({"alerts": []}), 200

    clauses = ["is_active = TRUE"]
    params: list[int] = []
    if campus_id is not None:
        clauses.append("campus_id = %s")
        params.append(campus_id)
    if zone_id is not None:
        clauses.append("zone_id = %s")
        params.append(zone_id)

    sql = f"""
        SELECT alert_id, incident_id, campus_id, zone_id, title, message,
               severity, published_at AS created_at
        FROM alerts
        WHERE {" AND ".join(clauses)}
        ORDER BY published_at DESC, alert_id DESC
    """

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        return jsonify({"alerts": rows}), 200
    except psycopg.Error:
        current_app.logger.exception("Failed to fetch alerts")
        return jsonify({"error": "Failed to fetch alerts"}), 500


@alerts_bp.post("/")
def publish_alert():
    """Publish a campus-wide alert linked to a verified incident."""
    user_id = session.get("user_id")
    role = (session.get("role") or "").upper()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401
    if role not in PUBLISHER_ROLES:
        return jsonify({"error": "Insufficient permissions"}), 403

    payload = request.get_json(silent=True)
    data: Mapping[str, object] = (
        payload if isinstance(payload, Mapping) else {}
    )
    raw_incident_id = data.get("incident_id")
    if isinstance(raw_incident_id, bool) or not isinstance(raw_incident_id, (str, int)):
        incident_id = 0
    else:
        try:
            incident_id = int(raw_incident_id)
        except ValueError:
            incident_id = 0
    title = data.get("title")
    message = data.get("message")
    if not isinstance(title, str) or not isinstance(message, str):
        title = ""
        message = ""
    title = title.strip()
    message = message.strip()
    severity_value = data.get("severity", "MEDIUM")
    severity = severity_value.strip().upper() if isinstance(severity_value, str) else ""

    if incident_id <= 0 or not title or not message:
        return jsonify({"error": "incident_id, title, and message are required"}), 400
    if severity not in VALID_SEVERITIES:
        return jsonify({"error": "severity must be LOW, MEDIUM, HIGH, or CRITICAL"}), 400

    conn = get_db()
    try:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT incident_id, campus_id, zone_id, verification_status
                    FROM incidents
                    WHERE incident_id = %s
                    FOR SHARE
                    """,
                    (incident_id,),
                )
                incident = cur.fetchone()
                if incident is None:
                    return jsonify({"error": "Incident not found"}), 404
                if incident["verification_status"] != "VERIFIED":
                    return (
                        jsonify({"error": "Only VERIFIED incidents can publish alerts"}),
                        409,
                    )

                cur.execute(
                    """
                    INSERT INTO alerts (
                        incident_id, campus_id, zone_id, title, message, severity, published_by
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    RETURNING alert_id, incident_id, campus_id, zone_id, title, message,
                              severity, published_at AS created_at
                    """,
                    (
                        incident_id,
                        incident["campus_id"],
                        incident["zone_id"],
                        title,
                        message,
                        severity,
                        user_id,
                    ),
                )
                alert = cur.fetchone()
                if alert is None:
                    raise psycopg.ProgrammingError("Alert insert did not return the created alert.")

                record_audit_event(
                    conn,
                    actor_id=user_id,
                    action="ALERT_PUBLISHED",
                    entity_type="ALERT",
                    entity_id=alert["alert_id"],
                    metadata={"incident_id": incident_id, "severity": severity},
                    ip_address=_client_ip(),
                )
        return jsonify({"alert": alert}), 201
    except psycopg.Error:
        current_app.logger.exception("Database error while publishing alert")
        return jsonify({"error": "Database error while publishing alert"}), 500
