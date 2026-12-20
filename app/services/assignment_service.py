from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg import errors
from psycopg.rows import dict_row

from .audit_service import record_audit_event


class AssignmentError(Exception):
    """Base domain error for incident assignment operations."""

    status_code = 400

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class NotFoundError(AssignmentError):
    status_code = 404


class ForbiddenZoneError(AssignmentError):
    status_code = 403


class AssignmentConflictError(AssignmentError):
    status_code = 409


@dataclass(frozen=True)
class AssignmentResult:
    assignment_id: int
    incident_id: int
    officer_id: int
    status: str


@dataclass(frozen=True)
class AssignmentTransitionResult:
    assignment_id: int
    incident_id: int
    officer_id: int
    status: str
    workflow_status: str


def self_assign_incident(
    conn: psycopg.Connection,
    *,
    incident_id: int,
    officer_id: int,
    officer_role: str,
) -> AssignmentResult:
    """Assign an open, verified incident to an available campus officer."""
    role = officer_role.upper()
    if role not in {"OFFICER", "ADMIN"}:
        raise ForbiddenZoneError("Only officers and administrators can self-assign incidents")

    created: dict[str, Any] | None = None
    try:
        with conn.transaction():
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(
                    """
                    SELECT incident_id, campus_id, zone_id,
                           verification_status, workflow_status
                    FROM incidents
                    WHERE incident_id = %s
                    FOR UPDATE NOWAIT
                    """,
                    (incident_id,),
                )
                incident = cur.fetchone()
                if incident is None:
                    raise NotFoundError("Incident not found")

                if incident["verification_status"] != "VERIFIED":
                    raise AssignmentConflictError("Only verified incidents can be assigned")
                if incident["workflow_status"] in ("RESOLVED", "CLOSED"):
                    raise AssignmentConflictError(
                        f"Cannot assign incident in {incident['workflow_status']} state"
                    )

                cur.execute(
                    """
                    SELECT assignment_id
                    FROM incident_assignments
                    WHERE incident_id = %s AND status = 'ACTIVE'
                    """,
                    (incident_id,),
                )
                if cur.fetchone() is not None:
                    raise AssignmentConflictError(
                        "Incident already has an active assignment"
                    )

                cur.execute(
                    """
                    SELECT u.user_id, op.active_campus_id, op.active_zone_id,
                           op.availability_status
                    FROM users u
                    JOIN officer_profiles op ON op.user_id = u.user_id
                    WHERE u.user_id = %s
                      AND u.role = %s
                      AND u.account_status = 'ACTIVE'
                    FOR UPDATE OF op
                    """,
                    (officer_id, role),
                )
                officer = cur.fetchone()
                if officer is None:
                    raise NotFoundError("Active officer profile not found")
                if officer["availability_status"] != "AVAILABLE":
                    raise ForbiddenZoneError("Officer must be AVAILABLE to self-assign")
                if officer["active_campus_id"] != incident["campus_id"]:
                    raise ForbiddenZoneError(
                        "Officer active campus does not match the incident campus"
                    )
                if (
                    officer["active_zone_id"] is not None
                    and officer["active_zone_id"] != incident["zone_id"]
                ):
                    raise ForbiddenZoneError(
                        "Officer active zone does not match the incident zone"
                    )

                cur.execute(
                    """
                    INSERT INTO incident_assignments (incident_id, officer_id, status)
                    VALUES (%s, %s, 'ACTIVE')
                    RETURNING assignment_id, incident_id, officer_id, status
                    """,
                    (incident_id, officer_id),
                )
                created = cur.fetchone()
                if created is None:
                    raise AssignmentError(
                        "Assignment insert did not return the created assignment",
                        status_code=500,
                    )

                cur.execute(
                    """
                    UPDATE incidents
                    SET workflow_status = CASE
                        WHEN workflow_status = 'OPEN' THEN 'ASSIGNED'
                        ELSE workflow_status
                    END,
                    updated_at = NOW()
                    WHERE incident_id = %s
                    """,
                    (incident_id,),
                )
                cur.execute(
                    """
                    UPDATE officer_profiles
                    SET availability_status = 'BUSY', updated_at = NOW()
                    WHERE user_id = %s
                    """,
                    (officer_id,),
                )
                record_audit_event(
                    conn,
                    actor_id=officer_id,
                    action="INCIDENT_SELF_ASSIGNED",
                    entity_type="INCIDENT",
                    entity_id=incident_id,
                    metadata={
                        "assignment_id": created["assignment_id"],
                        "campus_id": incident["campus_id"],
                        "zone_id": incident["zone_id"],
                    },
                )

    except errors.LockNotAvailable as exc:
        raise AssignmentConflictError(
            "Another officer is currently updating this incident"
        ) from exc
    except errors.UniqueViolation as exc:
        raise AssignmentConflictError(
            "Incident already has an active assignment"
        ) from exc
    except psycopg.Error as exc:
        raise AssignmentError(
            "Database error while assigning incident", status_code=500
        ) from exc

    if created is None:
        raise AssignmentError("Assignment was not created", status_code=500)

    return AssignmentResult(
        assignment_id=created["assignment_id"],
        incident_id=created["incident_id"],
        officer_id=created["officer_id"],
        status=created["status"],
    )


def _transition_active_assignment(
    conn: psycopg.Connection,
    *,
    incident_id: int,
    actor_user_id: int,
    actor_role: str,
    assignment_status: str,
    workflow_status: str,
    action: str,
) -> AssignmentTransitionResult:
    role = actor_role.upper()
    if role not in {"OFFICER", "ADMIN", "DISPATCHER"}:
        raise ForbiddenZoneError(
            "Only the assigned officer, admins, or dispatchers can update assignments"
        )

    updated: dict[str, Any] | None = None
    try:
        with conn.transaction():
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(
                    """
                    SELECT incident_id, verification_status, workflow_status
                    FROM incidents
                    WHERE incident_id = %s
                    FOR UPDATE NOWAIT
                    """,
                    (incident_id,),
                )
                incident = cur.fetchone()
                if incident is None:
                    raise NotFoundError("Incident not found")
                if incident["verification_status"] != "VERIFIED":
                    raise AssignmentConflictError(
                        "Only verified incidents can change assignments"
                    )
                if incident["workflow_status"] in {"RESOLVED", "CLOSED"}:
                    raise AssignmentConflictError(
                        f"Cannot update assignment for incident in "
                        f"{incident['workflow_status']} state"
                    )

                cur.execute(
                    """
                    SELECT assignment_id, incident_id, officer_id, status
                    FROM incident_assignments
                    WHERE incident_id = %s AND status = 'ACTIVE'
                    FOR UPDATE NOWAIT
                    """,
                    (incident_id,),
                )
                assignment = cur.fetchone()
                if assignment is None:
                    raise AssignmentConflictError(
                        "Incident does not have an active assignment"
                    )
                if role == "OFFICER" and assignment["officer_id"] != actor_user_id:
                    raise ForbiddenZoneError(
                        "Only the assigned officer can update this assignment"
                    )

                cur.execute(
                    """
                    UPDATE incident_assignments
                    SET status = %s, ended_at = NOW()
                    WHERE assignment_id = %s
                    RETURNING assignment_id, incident_id, officer_id, status
                    """,
                    (assignment_status, assignment["assignment_id"]),
                )
                updated = cur.fetchone()
                if updated is None:
                    raise AssignmentError(
                        "Assignment update did not return the updated record",
                        status_code=500,
                    )

                cur.execute(
                    """
                    UPDATE incidents
                    SET workflow_status = %s, updated_at = NOW()
                    WHERE incident_id = %s
                    """,
                    (workflow_status, incident_id),
                )
                cur.execute(
                    """
                    UPDATE officer_profiles
                    SET availability_status = 'AVAILABLE', updated_at = NOW()
                    WHERE user_id = %s
                    """,
                    (assignment["officer_id"],),
                )
                record_audit_event(
                    conn,
                    actor_id=actor_user_id,
                    action=action,
                    entity_type="INCIDENT",
                    entity_id=incident_id,
                    metadata={
                        "assignment_id": assignment["assignment_id"],
                        "previous_assignment_status": assignment["status"],
                        "assignment_status": updated["status"],
                        "previous_workflow_status": incident["workflow_status"],
                        "workflow_status": workflow_status,
                    },
                )
    except errors.LockNotAvailable as exc:
        raise AssignmentConflictError(
            "Another user is currently updating this incident"
        ) from exc
    except psycopg.Error as exc:
        raise AssignmentError(
            "Database error while updating assignment", status_code=500
        ) from exc

    if updated is None:
        raise AssignmentError("Assignment was not updated", status_code=500)

    return AssignmentTransitionResult(
        assignment_id=updated["assignment_id"],
        incident_id=updated["incident_id"],
        officer_id=updated["officer_id"],
        status=updated["status"],
        workflow_status=workflow_status,
    )


def release_assignment(
    conn: psycopg.Connection,
    *,
    incident_id: int,
    actor_user_id: int,
    actor_role: str,
) -> AssignmentTransitionResult:
    """Release an active assignment and reopen its verified incident."""
    return _transition_active_assignment(
        conn,
        incident_id=incident_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        assignment_status="RELEASED",
        workflow_status="OPEN",
        action="INCIDENT_ASSIGNMENT_RELEASED",
    )


def resolve_assignment(
    conn: psycopg.Connection,
    *,
    incident_id: int,
    actor_user_id: int,
    actor_role: str,
) -> AssignmentTransitionResult:
    """Complete an active assignment and resolve its incident atomically."""
    return _transition_active_assignment(
        conn,
        incident_id=incident_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        assignment_status="COMPLETED",
        workflow_status="RESOLVED",
        action="INCIDENT_ASSIGNMENT_RESOLVED",
    )


def serialize_assignment_error(err: AssignmentError) -> tuple[dict[str, Any], int]:
    """Convert a service exception into a Flask JSON response tuple."""
    return {"error": err.message}, err.status_code
