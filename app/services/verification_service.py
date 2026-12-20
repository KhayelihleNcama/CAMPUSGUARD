from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg import errors
from psycopg.rows import dict_row

from .audit_service import record_audit_event

VERIFIER_ROLES = {"ADMIN", "OFFICER"}
TERMINAL_STATUSES = {"RESOLVED", "CLOSED", "CANCELLED"}


class VerificationError(Exception):
    """Base domain error for incident verification and rejection."""

    status_code = 400

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class NotFoundError(VerificationError):
    status_code = 404


class ForbiddenVerificationError(VerificationError):
    status_code = 403


class VerificationConflictError(VerificationError):
    status_code = 409


@dataclass(frozen=True)
class VerificationResult:
    incident_id: int
    previous_status: str
    status: str
    workflow_status: str
    verified_by: int
    reason: str | None


def _review_incident(
    conn: psycopg.Connection,
    *,
    incident_id: int,
    actor_user_id: int,
    actor_role: str,
    target_status: str,
    action_name: str,
    reason: str | None = None,
) -> VerificationResult:
    if actor_role.upper() not in VERIFIER_ROLES:
        raise ForbiddenVerificationError(
            "Only officers or admins can review incidents"
        )

    cleaned_reason = (reason or "").strip() or None
    if target_status == "REJECTED" and cleaned_reason is None:
        raise VerificationError("A rejection reason is required")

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

                current_status = incident["verification_status"]
                current_workflow = incident["workflow_status"]
                if current_status == target_status:
                    raise VerificationConflictError(
                        f"Incident is already {target_status}"
                    )
                if current_workflow in TERMINAL_STATUSES:
                    raise VerificationConflictError(
                        f"Cannot review incident in {current_workflow} state"
                    )
                if current_status != "UNVERIFIED":
                    raise VerificationConflictError(
                        f"Cannot transition incident from {current_status} to {target_status}"
                    )

                next_workflow = (
                    "CLOSED" if target_status == "REJECTED" else current_workflow
                )
                cur.execute(
                    """
                    UPDATE incidents
                    SET verification_status = %s,
                        workflow_status = %s,
                        updated_at = NOW()
                    WHERE incident_id = %s
                    RETURNING incident_id, verification_status, workflow_status
                    """,
                    (target_status, next_workflow, incident_id),
                )
                updated = cur.fetchone()
                if updated is None:
                    raise VerificationError(
                        "Incident update did not return the updated record",
                        status_code=500,
                    )

                cur.execute(
                    """
                    INSERT INTO incident_verifications (
                        incident_id, verified_by, decision, notes
                    )
                    VALUES (%s, %s, %s, %s)
                    """,
                    (incident_id, actor_user_id, target_status, cleaned_reason),
                )
                record_audit_event(
                    conn,
                    actor_id=actor_user_id,
                    action=action_name,
                    entity_type="INCIDENT",
                    entity_id=incident_id,
                    metadata={
                        "decision": target_status,
                        "previous_status": current_status,
                        "workflow_status": updated["workflow_status"],
                        "notes": cleaned_reason,
                    },
                )

        return VerificationResult(
            incident_id=updated["incident_id"],
            previous_status=current_status,
            status=updated["verification_status"],
            workflow_status=updated["workflow_status"],
            verified_by=actor_user_id,
            reason=cleaned_reason,
        )
    except errors.LockNotAvailable as exc:
        raise VerificationConflictError(
            "Another reviewer is currently updating this incident"
        ) from exc
    except psycopg.Error as exc:
        raise VerificationError(
            "Database error while updating incident verification status",
            status_code=500,
        ) from exc


def verify_incident(
    conn: psycopg.Connection,
    *,
    incident_id: int,
    actor_user_id: int,
    actor_role: str,
    notes: str | None = None,
) -> VerificationResult:
    """Transition an unverified incident to VERIFIED atomically."""
    return _review_incident(
        conn,
        incident_id=incident_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        target_status="VERIFIED",
        action_name="INCIDENT_VERIFIED",
        reason=notes,
    )


def reject_incident(
    conn: psycopg.Connection,
    *,
    incident_id: int,
    actor_user_id: int,
    actor_role: str,
    reason: str,
) -> VerificationResult:
    """Reject an unverified incident and close its workflow atomically."""
    return _review_incident(
        conn,
        incident_id=incident_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        target_status="REJECTED",
        action_name="INCIDENT_REJECTED",
        reason=reason,
    )


def serialize_verification_error(
    err: VerificationError,
) -> tuple[dict[str, Any], int]:
    return {"error": err.message}, err.status_code