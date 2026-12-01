import os
import dotenv
from flask import Flask, session
from sqlalchemy import text
from assets.messages.messages import translations
from models import db
from routes import admin_bp, auth_bp, public_bp, share_bp, user_bp

dotenv.load_dotenv()

app = Flask(__name__)
# Session Secret Key
app.secret_key = os.environ.get("SECRET_KEY", "matdishebat")

# ===========================
#  DATABASE CONFIG
# ===========================
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///stroke.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db.init_app(app)


# ===========================
#  CONTEXT PROCESSOR (I18N)
# ===========================
@app.context_processor
def inject_conf_var():
    lang = session.get("lang", "id")

    def t(key):
        return translations.get(lang, translations["id"]).get(key, key)

    return dict(t=t, lang=lang)


# ===========================
#  REGISTER BLUEPRINTS
# ===========================
app.register_blueprint(public_bp)
app.register_blueprint(admin_bp)
app.register_blueprint(auth_bp)
app.register_blueprint(user_bp)
app.register_blueprint(share_bp)


def ensure_schema():
    db.create_all()
    user_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(users)")).fetchall()]
    if "public_key" not in user_cols:
        db.session.execute(text("ALTER TABLE users ADD COLUMN public_key TEXT"))

    doc_cols = [
        row[1] for row in db.session.execute(text("PRAGMA table_info(private_documents)")).fetchall()
    ]
    if "is_signed" not in doc_cols:
        db.session.execute(
            text("ALTER TABLE private_documents ADD COLUMN is_signed BOOLEAN NOT NULL DEFAULT 0")
        )
    if "signed_at" not in doc_cols:
        db.session.execute(text("ALTER TABLE private_documents ADD COLUMN signed_at DATETIME"))
    if "signature_reason" not in doc_cols:
        db.session.execute(
            text("ALTER TABLE private_documents ADD COLUMN signature_reason VARCHAR(255)")
        )
    db.session.commit()


with app.app_context():
    ensure_schema()


# ===========================
#     RUN SERVER
# ===========================
if __name__ == "__main__":
    with app.app_context():
        ensure_schema()
        print("Database siap → stroke.db dibuat")
    app.run(debug=True)
