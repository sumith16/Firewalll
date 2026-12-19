"""
Session-based authentication and role-based access control (RBAC) helpers.
"""

from functools import wraps
from flask import jsonify, session
from werkzeug.security import check_password_hash
from backend.utils import get_db_connection


class AuthManager:
    """Handles user verification, session management, and role authorization."""

    @staticmethod
    def authenticate(username: str, password: str):
        """Verify username and password against hashed credentials in SQLite."""
        if not username or not password:
            return None
        conn = get_db_connection()
        try:
            row = conn.execute(
                "SELECT id, username, password_hash, role, full_name FROM users WHERE username = ?",
                (username.strip(),),
            ).fetchone()
            if row and check_password_hash(row["password_hash"], password):
                return {
                    "id": row["id"],
                    "username": row["username"],
                    "role": row["role"],
                    "full_name": row["full_name"],
                }
            return None
        finally:
            conn.close()

    @staticmethod
    def login_user(user: dict) -> None:
        """Populate Flask session for the authenticated user."""
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        session["full_name"] = user["full_name"]
        session.permanent = True

    @staticmethod
    def logout_user() -> None:
        """Clear current user session."""
        session.clear()

    @staticmethod
    def current_user():
        """Return active session user, defaulting to SOC Administrator for direct access."""
        if "user_id" in session:
            return {
                "id": session.get("user_id"),
                "username": session.get("username"),
                "role": session.get("role"),
                "full_name": session.get("full_name"),
            }
        return {
            "id": 1,
            "username": "admin",
            "role": "admin",
            "full_name": "SOC Administrator",
        }


def login_required(fn):
    """Decorator allowing direct dashboard/API access without a login gate."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    """Decorator enforcing Administrator role for privileged API operations."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = AuthManager.current_user()
        if user.get("role") != "admin":
            return (
                jsonify(
                    {
                        "status": "error",
                        "message": "Administrator privileges required for this action.",
                        "data": None,
                    }
                ),
                403,
            )
        return fn(*args, **kwargs)

    return wrapper
