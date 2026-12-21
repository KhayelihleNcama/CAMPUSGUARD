from functools import wraps
from flask import (
    Blueprint,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

pages_bp = Blueprint("pages", __name__)

OFFICER_PAGE_ROLES = {"OFFICER", "ADMIN"}
PORTAL_PAGE_ROLES = {"STUDENT", "STAFF", "OFFICER", "ADMIN"}


def _is_api_request() -> bool:
    if request.path.startswith(("/api/", "/incidents/")):
        return True
    if request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json:
        return True

    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return (
        best == "application/json"
        and request.accept_mimetypes["application/json"]
        > request.accept_mimetypes["text/html"]
    )


def _page_roles_required(*allowed_roles: str):
    allowed = {r.upper() for r in allowed_roles}

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            user_id = session.get("user_id")
            if not user_id:
                if _is_api_request():
                    return jsonify({"error": "Authentication required"}), 401
                return redirect(url_for("auth.login_form", next=request.path))
            role = (session.get("role") or "").strip().upper()
            if role not in allowed:
                return jsonify({"error": "Forbidden for current role."}), 403
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


@pages_bp.get("/officer/queue")
@_page_roles_required(*OFFICER_PAGE_ROLES)
def officer_queue_page():
    return render_template("officer/queue.html")


@pages_bp.get("/officer/map")
@_page_roles_required(*OFFICER_PAGE_ROLES)
def officer_map_page():
    return render_template("officer/map.html")


@pages_bp.get("/portal")
@_page_roles_required(*PORTAL_PAGE_ROLES)
def portal_index_page():
    return render_template("portal/index.html")
