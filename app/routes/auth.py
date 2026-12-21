import re
from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
import psycopg
from collections.abc import Mapping

from app.extensions import get_db
from app.security import hash_password, rotate_csrf_token, verify_password
from app.services.audit_service import record_audit_event

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")

# Staff/institutional addresses use @dut.ac.za; student addresses are commonly
# @dut4life.ac.za (confirm exact campus student domain rules with DUT IT/lecturer).
ALLOWED_SELF_SIGNUP_ROLES = {"STUDENT", "STAFF"}
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ALLOWED_DUT_DOMAINS = ("@dut.ac.za", "@dut4life.ac.za")


def _payload() -> dict:
    if request.is_json:
        value = request.get_json(silent=True)
        return dict(value) if isinstance(value, Mapping) else {}
    return request.form.to_dict(flat=True)


def _wants_json() -> bool:
    return request.path.startswith("/api/") or request.is_json


def _is_valid_dut_email(email: str) -> bool:
    normalized = (email or "").strip().lower()
    if not EMAIL_RE.match(normalized):
        return False
    return normalized.endswith(ALLOWED_DUT_DOMAINS)


def _record_audit(conn, actor_id, action: str, entity_id: str | None, metadata: dict):
    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr)
    if ip_addr and "," in ip_addr:
        ip_addr = ip_addr.split(",")[0].strip()
    record_audit_event(
        conn,
        actor_id=actor_id,
        action=action,
        entity_type="USER",
        entity_id=entity_id,
        metadata=metadata,
        ip_address=ip_addr,
    )


@auth_bp.get("/register")
def register_form():
    return render_template("auth/register.html")


@auth_bp.post("/register")
def register():
    payload = _payload()
    full_name = (payload.get("full_name") or "").strip()
    email = (payload.get("email") or "").strip().lower()
    password = payload.get("password") or ""
    requested_role = (payload.get("role") or "STUDENT").strip().upper()

    if len(full_name) < 2:
        msg = "Full name must be at least 2 characters."
        return (jsonify({"error": msg}), 400) if _wants_json() else (flash(msg, "error"), redirect(url_for("auth.register_form")))[1]

    if not _is_valid_dut_email(email):
        msg = "Registration requires a valid DUT email address."
        return (jsonify({"error": msg}), 400) if _wants_json() else (flash(msg, "error"), redirect(url_for("auth.register_form")))[1]

    if len(password) < 8:
        msg = "Password must be at least 8 characters."
        return (jsonify({"error": msg}), 400) if _wants_json() else (flash(msg, "error"), redirect(url_for("auth.register_form")))[1]

    # Security rule: privileged roles (OFFICER, ADMIN) must be provisioned by an admin.
    role = requested_role if requested_role in ALLOWED_SELF_SIGNUP_ROLES else "STUDENT"
    password_hash = hash_password(password)

    conn = get_db(current_app)
    try:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (full_name, email, password_hash, role, account_status)
                    VALUES (%s, %s, %s, %s, 'ACTIVE')
                    RETURNING user_id, email, role, account_status
                    """,
                    (full_name, email, password_hash, role),
                )
                user = cur.fetchone()
                if user is None:
                    raise psycopg.InternalError("User insert did not return the created account.")
                _record_audit(
                    conn,
                    actor_id=user["user_id"],
                    action="AUTH_REGISTER",
                    entity_id=str(user["user_id"]),
                    metadata={"role": role},
                )
    except psycopg.errors.UniqueViolation:
        msg = "An account with that DUT email already exists."
        if _wants_json():
            return jsonify({"error": msg}), 409
        flash(msg, "error")
        return redirect(url_for("auth.register_form"))

    if _wants_json():
        return jsonify({"user_id": user["user_id"], "role": user["role"]}), 201
    flash("Registration successful. Please log in.", "success")
    return redirect(url_for("auth.login_form"))


@auth_bp.get("/login")
def login_form():
    return render_template("auth/login.html")


@auth_bp.post("/login")
def login():
    payload = _payload()
    email = (payload.get("email") or "").strip().lower()
    password = payload.get("password") or ""

    if not email or not password:
        msg = "Email and password are required."
        if _wants_json():
            return jsonify({"error": msg}), 400
        flash(msg, "error")
        return redirect(url_for("auth.login_form"))

    conn = get_db(current_app)
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, full_name, email, password_hash, role, account_status
                FROM users
                WHERE email = %s
                """,
                (email,),
            )
            user = cur.fetchone()

        if user is None:
            msg = "Invalid email or password."
            if _wants_json():
                return jsonify({"error": msg}), 401
            flash(msg, "error")
            return redirect(url_for("auth.login_form"))

        if not verify_password(password, user["password_hash"]):
            msg = "Invalid email or password."
            if _wants_json():
                return jsonify({"error": msg}), 401
            flash(msg, "error")
            return redirect(url_for("auth.login_form"))

        if user["account_status"] != "ACTIVE":
            msg = "Account is not active. Contact an administrator."
            if _wants_json():
                return jsonify({"error": msg}), 403
            flash(msg, "error")
            return redirect(url_for("auth.login_form"))

        role = (user["role"] or "").upper()
        _record_audit(
            conn,
            actor_id=user["user_id"],
            action="AUTH_LOGIN",
            entity_id=str(user["user_id"]),
            metadata={"role": role},
        )

    session.clear()
    session["user_id"] = user["user_id"]
    session["role"] = role
    session["full_name"] = user["full_name"]
    rotate_csrf_token()

    if _wants_json():
        return jsonify({"user_id": user["user_id"], "role": role}), 200

    role_home = {
        "ADMIN": "incidents.verification_queue",
        "OFFICER": "incidents.verification_queue",
        "STUDENT": "incidents.my_incidents",
        "STAFF": "incidents.my_incidents",
    }
    return redirect(url_for(role_home.get(role, "incidents.my_incidents")))


@auth_bp.post("/logout")
def logout():
    user_id = session.get("user_id")
    if user_id:
        conn = get_db(current_app)
        with conn.transaction():
            _record_audit(
                conn,
                actor_id=user_id,
                action="AUTH_LOGOUT",
                entity_id=str(user_id),
                metadata={},
            )
    session.clear()
    rotate_csrf_token()
    if _wants_json():
        return jsonify({"status": "logged_out"}), 200
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login_form"))
