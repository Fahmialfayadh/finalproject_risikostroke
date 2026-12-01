"""Flask application factory for the trusted-server healthcare workflow."""
import hashlib
import hmac
import os
import secrets
import time
from datetime import timedelta
from pathlib import Path

import dotenv
from flask import Flask, abort, g, jsonify, render_template, request, session
from sqlalchemy import event, case
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.engine import Engine
from werkzeug.exceptions import HTTPException

from assets.messages.messages import translations
from db.base import db
from models import User, RateBucket
from models.healthcare import identifier
from crypto.aead import EnvelopeCipher
from services.key_management_service import KeyStore
from services.audit_service import audit


@event.listens_for(Engine, "connect")
def sqlite_foreign_keys(connection, _record):
    import sqlite3
    if isinstance(connection, sqlite3.Connection):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=15000")


def create_app(config=None):
    dotenv.load_dotenv()
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///stroke_v2.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        KEY_STORE_DIR=os.environ.get("KEY_STORE_DIR"),
        KEK_ID=os.environ.get("KEK_ID"), ISSUER_KEY_ID=os.environ.get("ISSUER_KEY_ID"),
        KEY_PASSPHRASE=os.environ.get("KEY_PASSPHRASE"),
        ISSUER_NAME=os.environ.get("ISSUER_NAME", "Stroke Risk Assessment Application"),
        ENCRYPTED_STORAGE_DIR=os.environ.get("ENCRYPTED_STORAGE_DIR", str(Path(app.instance_path) / "encrypted_v2")),
        MAX_CONTENT_LENGTH=6 * 1024 * 1024, MAX_PDF_BYTES=5 * 1024 * 1024,
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2), RATE_LIMIT_ENABLED=True,
    )
    if config:
        app.config.update(config)
    for name in ("SECRET_KEY", "KEY_STORE_DIR", "KEK_ID", "ISSUER_KEY_ID", "KEY_PASSPHRASE"):
        if not app.config.get(name):
            raise ValueError(f"Missing required secure configuration: {name}")
    if len(app.config["SECRET_KEY"]) < 32:
        raise ValueError("SECRET_KEY must contain at least 32 random characters")
    keys = KeyStore(app.config["KEY_STORE_DIR"], app.config["KEK_ID"],
                    app.config["ISSUER_KEY_ID"], app.config["KEY_PASSPHRASE"])
    app.extensions["key_store"], app.extensions["cipher"] = keys, EnvelopeCipher(keys)
    db.init_app(app)

    from routes.auth import auth_bp
    from routes.public import public_bp
    from routes.user import user_bp
    from routes.admin import admin_bp
    from routes.assessments import assessments_bp
    from routes.reports import reports_bp
    from routes.documents import documents_bp
    from routes.consent import consent_bp
    for blueprint in (auth_bp, public_bp, user_bp, admin_bp, assessments_bp, reports_bp, documents_bp, consent_bp):
        app.register_blueprint(blueprint)

    @app.before_request
    def security():
        g.request_id = identifier()
        g.user = db.session.get(User, session["user_id"]) if session.get("user_id") else None
        if g.user and g.user.account_status != "active":
            session.clear()
            g.user = None
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        session.permanent = True
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
            if not supplied or not hmac.compare_digest(supplied, session["csrf_token"]):
                abort(400, "CSRF token missing or invalid")
        if app.config["RATE_LIMIT_ENABLED"] and request.method == "POST":
            window = int(time.time() // 60)
            group = "auth" if request.endpoint in {"auth.login", "auth.register"} else "write"
            limit = 10 if group == "auth" else 60
            key = hashlib.sha256(f"{request.remote_addr}:{group}".encode()).hexdigest()
            statement = insert(RateBucket).values(key=key, window=window, count=1)
            statement = statement.on_conflict_do_update(index_elements=["key"], set_={
                "window": window, "count": case((RateBucket.window == window, RateBucket.count + 1), else_=1)})
            db.session.execute(statement)
            db.session.commit()
            count = db.session.get(RateBucket, key).count
            if count > limit:
                abort(429, "Request limit exceeded; retry in one minute")

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Request-ID"] = g.request_id
        return response

    @app.errorhandler(HTTPException)
    def rejected(error):
        db.session.rollback()
        if error.code in {400, 401, 403, 404, 409, 413, 429}:
            audit("http.rejected", outcome=str(error.code))
            db.session.commit()
        if request.is_json or request.accept_mimetypes.best == "application/json":
            return jsonify(error=error.description), error.code
        return render_template("error_v2.html", message=error.description, code=error.code), error.code

    @app.context_processor
    def context():
        lang = session.get("lang", "id")
        return dict(t=lambda key: translations.get(lang, translations["id"]).get(key, key),
                    lang=lang, current_user=g.user, csrf_token=lambda: session["csrf_token"])

    from migrations.v2 import initialize
    from manage import register_commands
    with app.app_context():
        initialize()
        keys.register_issuer()
    register_commands(app)
    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
