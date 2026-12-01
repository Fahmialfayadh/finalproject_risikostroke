import pytest
from app import create_app
from manage import provision
from db.base import db
from models import User


@pytest.fixture
def app(tmp_path):
    keys = tmp_path / "keys"
    provision(keys, "test-passphrase-long-enough")
    application = create_app(dict(TESTING=True, SECRET_KEY="test-secret-" * 4,
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{tmp_path / 'test.sqlite'}",
        KEY_STORE_DIR=str(keys), KEK_ID="kek-v1", ISSUER_KEY_ID="issuer-v1",
        KEY_PASSPHRASE="test-passphrase-long-enough", SESSION_COOKIE_SECURE=False,
        ENCRYPTED_STORAGE_DIR=tmp_path / "encrypted", MIGRATION_BACKUP_DIR=tmp_path / "backups", RATE_LIMIT_ENABLED=False))
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def accounts(app):
    result = {}
    with app.app_context():
        for key, role, status in [("patient", "patient", "unverified"), ("other", "patient", "unverified"),
                ("doctor", "doctor", "verified"), ("unverified", "doctor", "unverified"), ("admin", "admin", "unverified")]:
            user = User(username=key, password="unused-test-hash", role=role,
                        verification_status=status, professional_reference="TEST-REF" if role == "doctor" else None)
            db.session.add(user)
            db.session.flush()
            result[key] = user.id
        db.session.commit()
    return result
