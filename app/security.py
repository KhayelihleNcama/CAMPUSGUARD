from functools import wraps
import bcrypt
from flask import abort, session


def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except (TypeError, ValueError):
        return False


def roles_required(*allowed_roles: str):
    allowed = {role.upper() for role in allowed_roles}

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            user_id = session.get("user_id")
            role = (session.get("role") or "").upper()
            if not user_id:
                abort(401)
            if role not in allowed:
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped

    return decorator

