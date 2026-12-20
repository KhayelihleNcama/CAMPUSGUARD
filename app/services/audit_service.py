from collections.abc import Mapping
from typing import Any

import psycopg
from psycopg.types.json import Jsonb


def record_audit_event(
    conn: psycopg.Connection,
    *,
    actor_id: int | None,
    action: str,
    entity_type: str,
    entity_id: int | str | None,
    metadata: Mapping[str, Any] | None = None,
    ip_address: str | None = None,
) -> None:
    """Write an audit event using CAMPUSGUARD's audit_logs schema."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO audit_logs (
                actor_id, action, entity_type, entity_id, metadata_json, ip_address
            )
            VALUES (%s, %s, %s, %s, %s::jsonb, %s::inet)
            """,
            (
                actor_id,
                action,
                entity_type,
                str(entity_id) if entity_id is not None else None,
                Jsonb(dict(metadata) if metadata is not None else {}),
                ip_address,
            ),
        )