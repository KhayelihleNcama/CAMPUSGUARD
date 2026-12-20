from flask import Flask, g, jsonify, request
import psycopg
from psycopg.rows import dict_row
from typing import Any, cast
from .routes.alerts import alerts_bp
from .routes.assignments import assignments_bp
from .routes.auth import auth_bp
from .routes.campuses import campuses_bp
from .routes.incidents import incidents_bp
from .routes.verifications import verifications_bp


try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from .config import Config


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)
    app.register_blueprint(auth_bp)
    app.register_blueprint(campuses_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(assignments_bp)
    app.register_blueprint(verifications_bp)
    app.register_blueprint(alerts_bp)

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db_conn", None)
        if conn is not None and not conn.closed:
            conn.close()

    @app.get("/health")
    def health():
        dsn = app.config.get("DATABASE_URL") or Config.DATABASE_URL
        try:
            with psycopg.connect(dsn, row_factory=cast(Any, dict_row)) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 AS ok")
                    cur.fetchone()
            return jsonify({"status": "ok", "service": "CAMPUSGUARD", "db": "connected"}), 200
        except psycopg.Error:
            return jsonify({"status": "degraded", "service": "CAMPUSGUARD", "db": "unreachable"}), 503

    @app.errorhandler(401)
    def unauthorized(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required"}), 401
        return "Authentication required", 401

    @app.errorhandler(403)
    def forbidden(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Insufficient permissions"}), 403
        return "Forbidden", 403

    return app
