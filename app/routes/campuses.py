from flask import Blueprint, current_app, jsonify
import psycopg

from ..extensions import get_db

campuses_bp = Blueprint("campuses", __name__, url_prefix="/api/campuses")


@campuses_bp.get("/")
def list_campuses():
    """Return active campuses for incident reporting."""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT campus_id, name, code
                FROM campuses
                WHERE is_active = TRUE
                ORDER BY name
                """
            )
            campuses = cur.fetchall()
        return jsonify({"campuses": campuses}), 200
    except psycopg.Error:
        current_app.logger.exception("Failed to fetch campuses")
        return jsonify({"error": "Failed to fetch campuses"}), 500
