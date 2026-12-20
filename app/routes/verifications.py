from collections.abc import Mapping
from dataclasses import asdict

from flask import Blueprint, current_app, jsonify, request, session
import psycopg

from ..extensions import get_db
from ..services.verification_service import (
    VERIFIER_ROLES,
    VerificationError,
    reject_incident,
    serialize_verification_error,
    verify_incident,
)

verifications_bp = Blueprint(
    "verifications", __name__, url_prefix="/api/incidents"
)


def _payload() -> Mapping[str, object]:
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, Mapping) else {}


def _auth_context() -> tuple[int | None, str]:
    return session.get("user_id"), (session.get("role") or "").upper()


def _review_response(
    incident_id: int,
    *,
    notes: str | None = None,
    rejection_reason: str | None = None,
):
    user_id, role = _auth_context()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401
    if role not in VERIFIER_ROLES:
        return jsonify({"error": "Insufficient permissions"}), 403

    try:
        conn = get_db()
        if rejection_reason is None:
            result = verify_incident(
                conn,
                incident_id=incident_id,
                actor_user_id=user_id,
                actor_role=role,
                notes=notes,
            )
        else:
            result = reject_incident(
                conn,
                incident_id=incident_id,
                actor_user_id=user_id,
                actor_role=role,
                reason=rejection_reason,
            )
        return jsonify({"incident": asdict(result)}), 200
    except VerificationError as exc:
        body, status = serialize_verification_error(exc)
        return jsonify(body), status
    except psycopg.Error:
        current_app.logger.exception("Database connection error while reviewing incident")
        return jsonify({"error": "Database error while updating incident verification status"}), 500


@verifications_bp.post("/<int:incident_id>/verify")
def verify_incident_route(incident_id: int):
    notes = _payload().get("notes")
    if notes is not None and not isinstance(notes, str):
        return jsonify({"error": "notes must be a string"}), 400
    return _review_response(incident_id, notes=notes)


@verifications_bp.post("/<int:incident_id>/reject")
def reject_incident_route(incident_id: int):
    reason = _payload().get("reason", "")
    if not isinstance(reason, str):
        return jsonify({"error": "reason must be a string"}), 400
    return _review_response(incident_id, rejection_reason=reason)
