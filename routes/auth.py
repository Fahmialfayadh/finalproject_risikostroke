import secrets
from flask import Blueprint, abort, g, jsonify, redirect, render_template, request, session
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash
from db.base import db
from models import User
from services.audit_service import audit

auth_bp = Blueprint("auth", __name__)


def body():
    data = request.get_json() if request.is_json else request.form
    if not hasattr(data, "get"):
        abort(400, "Object required")
    return data


def signed_in(user):
    session.clear()
    session.update(user_id=user.id, username=user.username, csrf_token=secrets.token_urlsafe(32))
    if request.is_json:
        return jsonify(id=user.id, role=user.role, csrf_token=session["csrf_token"])
    return redirect("/share" if user.role == "doctor" else "/admin" if user.role == "admin" else "/calculator")


@auth_bp.get("/auth/csrf")
def csrf():
    return jsonify(csrf_token=session["csrf_token"])


@auth_bp.route("/auth/register", methods=["POST"])
@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")
    data = body()
    if data.get("role", "patient") != "patient" or any(key in data for key in ("admin", "verification_status", "account_status")):
        abort(403, "Public registration creates patient accounts only")
    username, password = data.get("username", ""), data.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str) or not 3 <= len(username.strip()) <= 50 or not 10 <= len(password) <= 256:
        abort(400, "Username must have 3–50 characters and password 10–256 characters")
    if not request.is_json and data.get("confirm_password") != password:
        abort(400, "Password confirmation does not match")
    user = User(username=username.strip(), password=generate_password_hash(password), role="patient")
    db.session.add(user)
    try:
        db.session.flush()
        audit("account.registered", "user", user.id, actor_id=user.id)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        abort(409, "Username already exists")
    return signed_in(user)


@auth_bp.route("/auth/login", methods=["POST"])
@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    data = body()
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or len(password) > 256:
        abort(400)
    user = db.session.query(User).filter_by(username=username.strip()).first()
    if not user or not check_password_hash(user.password, password) or user.account_status != "active":
        audit("account.login", outcome="denied")
        db.session.commit()
        abort(401, "Invalid credentials or inactive account")
    audit("account.login", "user", user.id, actor_id=user.id)
    db.session.commit()
    return signed_in(user)


@auth_bp.post("/auth/logout")
@auth_bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True) if request.is_json else redirect("/login")
