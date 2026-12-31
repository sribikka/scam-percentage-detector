"""
auth.py – session management, password hashing, decorators.
"""

import functools
from flask import session, redirect, url_for, jsonify, flash
from werkzeug.security import generate_password_hash, check_password_hash
import storage


# ─────────────────────── password helpers ───────────────────────

def hash_password(plain: str) -> str:
    return generate_password_hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    return check_password_hash(hashed, plain)


# ─────────────────────── session helpers ────────────────────────

def log_in(user_id: int, username: str, role: str):
    session.permanent = True
    session["user_id"] = user_id
    session["username"] = username
    session["role"] = role


def log_out():
    session.clear()


def current_user():
    return session.get("username")


def current_user_id():
    return session.get("user_id")


def current_role():
    return session.get("role", "user")


def is_logged_in() -> bool:
    return "user_id" in session


def is_admin() -> bool:
    return session.get("role") == "admin"


# ─────────────────────── decorators ────────────────────────────

def login_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if not is_logged_in():
            flash("Please log in to access that page.")
            return redirect(url_for("web.login"))
        # re-check account still active
        user = storage.get_user_by_id(current_user_id())
        if user and not user["is_active"]:
            log_out()
            flash("Your account has been disabled. Contact the administrator.")
            return redirect(url_for("web.login"))
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if not is_logged_in():
            flash("Please log in to access that page.")
            return redirect(url_for("web.login"))
        if not is_admin():
            flash("Admin access required.")
            return redirect(url_for("web.dashboard"))
        return f(*args, **kwargs)
    return wrapper


def api_login_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if not is_logged_in():
            return jsonify({"error": "Login required."}), 401
        return f(*args, **kwargs)
    return wrapper
