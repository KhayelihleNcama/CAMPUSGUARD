from dataclasses import asdict

from flask import Blueprint, current_app, jsonify, session

from ..extensions import get_db
from ..services.assignment_service import (
    AssignmentError,
    release_assignment,
    resolve_assignment,
    self_assign_incident,
    serialize_assignment_error,
)

assignments_bp = Blueprint("assignments", __name__, url_prefix="/api/incidents")


@assignments_bp.post("/<int:incident_id>/self-assign")
def self_assign(incident_id: int):
    user_id = session.get("user_id")
    role = session.get("role")
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    try:
        result = self_assign_incident(
            get_db(current_app),
            incident_id=incident_id,
            officer_id=user_id,
            officer_role=role or "",
        )
        return jsonify(asdict(result)), 201
    except AssignmentError as exc:
        payload, status = serialize_assignment_error(exc)
        return jsonify(payload), status


@assignments_bp.post("/<int:incident_id>/release")
def release(incident_id: int):
    user_id = session.get("user_id")
    role = session.get("role")
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    try:
        result = release_assignment(
            get_db(current_app),
            incident_id=incident_id,
            actor_user_id=user_id,
            actor_role=role or "",
        )
        return jsonify(asdict(result)), 200
    except AssignmentError as exc:
        payload, status = serialize_assignment_error(exc)
        return jsonify(payload), status


@assignments_bp.post("/<int:incident_id>/resolve")
def resolve(incident_id: int):
    user_id = session.get("user_id")
    role = session.get("role")
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    try:
        result = resolve_assignment(
            get_db(current_app),
            incident_id=incident_id,
            actor_user_id=user_id,
            actor_role=role or "",
        )
        return jsonify(asdict(result)), 200
    except AssignmentError as exc:
        payload, status = serialize_assignment_error(exc)
        return jsonify(payload), status
