import json
import sqlite3
import hashlib
from datetime import datetime
import pytest
from werkzeug.security import generate_password_hash
from db.base import db
from models import User, Assessment, Document, AccessGrant
from crypto.operations.get_cipher import get_cipher
from crypto.cipher.aes import AES
from migrations.legacy import migrate
from services.risk_service import read_snapshot
from services.document_service import read_document
from tests.helpers import INPUTS, sample_pdf


@pytest.mark.parametrize("method,key", [("AES", "1234567890123456"), ("DES", "12345678"), ("RC4", "1234567890123456")])
def test_legacy_import_uses_actual_cipher_preserves_source_and_requires_new_consent(app, tmp_path, method, key):
    source = tmp_path / "legacy.sqlite"
    encrypted = get_cipher(method=method, key=key).encrypt(json.dumps(INPUTS))
    uploads = tmp_path / "legacy_uploads"
    uploads.mkdir()
    dek, master = "random-document-key-32-characters", "legacy-master-16"
    original_document = sample_pdf()
    (uploads / "old.enc").write_bytes(AES(dek).encrypt_bytes(original_document))
    with sqlite3.connect(source) as conn:
        conn.executescript('''CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
CREATE TABLE stroke_records (id INTEGER PRIMARY KEY, user_id INTEGER, encrypted_payload TEXT, risk_score REAL, created_at TEXT);
CREATE TABLE private_documents (id INTEGER PRIMARY KEY, user_id INTEGER, encrypted_filepath TEXT, wrapped_key TEXT, filename TEXT);
CREATE TABLE access_requests (id INTEGER PRIMARY KEY, status TEXT);''')
        conn.execute("INSERT INTO users VALUES (1, ?, ?)", ("legacy-patient", generate_password_hash("legacy-password")))
        conn.execute("INSERT INTO stroke_records VALUES (1, 1, ?, 0.123, ?)", (encrypted, datetime.now().isoformat()))
        conn.execute("INSERT INTO private_documents VALUES (1, 1, 'old.enc', ?, 'legacy.pdf')", (AES(master).encrypt(dek),))
        conn.execute("INSERT INTO access_requests VALUES (1, 'APPROVED')")
    digest = hashlib.sha256(source.read_bytes()).digest()
    with app.app_context():
        assert migrate(source, method, key, master, uploads) == 1
        item = db.session.query(Assessment).one()
        assert read_snapshot(item)["result"]["prob"] == 0.123
        assert read_snapshot(item)["inputs"] == INPUTS
        assert "Patient Sensitive Name" not in item.envelope
        assert db.session.query(AccessGrant).count() == 0
        assert db.session.query(User).one().role == "patient"
        assert read_document(db.session.query(Document).one()) == original_document
    assert hashlib.sha256(source.read_bytes()).digest() == digest


def test_wrong_legacy_key_rolls_back_without_touching_source(app, tmp_path):
    source = tmp_path / "legacy.sqlite"
    with sqlite3.connect(source) as conn:
        conn.executescript('''CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
CREATE TABLE stroke_records (id INTEGER PRIMARY KEY, user_id INTEGER, encrypted_payload TEXT, risk_score REAL, created_at TEXT);''')
        conn.execute("INSERT INTO users VALUES (1, 'legacy', 'unused')")
        conn.execute("INSERT INTO stroke_records VALUES (1, 1, ?, 0.2, ?)", (AES("correct-key-12345").encrypt(json.dumps(INPUTS)), datetime.now().isoformat()))
    before = source.read_bytes()
    with app.app_context():
        with pytest.raises(Exception):
            migrate(source, "AES", "wrong-key-1234567", None)
        assert db.session.query(User).count() == 0
        assert db.session.query(Assessment).count() == 0
    assert source.read_bytes() == before
