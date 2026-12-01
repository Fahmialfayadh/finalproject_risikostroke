"""Explicit, all-or-nothing import using the actual legacy cipher and keys."""
import json
import math
import os
import sqlite3
from datetime import datetime
from pathlib import Path

from flask import current_app
from db.base import db
from models import User, Assessment, SchemaMigration
from models.healthcare import identifier
from crypto.aead import canonical
from crypto.operations.get_cipher import get_cipher
from crypto.cipher.aes import AES
from services.document_service import store_document, remove_object
from services.risk_service import calculate
from services.audit_service import audit


def migrate(source, method, encryption_key, master_key, upload_dir=None):
    if not encryption_key:
        raise ValueError("LEGACY_ENCRYPTION_KEY is required, including for historical default keys")
    if db.session.query(User).count() or db.session.query(Assessment).count():
        raise ValueError("Import requires an empty v2 destination")
    source = Path(source).resolve()
    if source == Path(db.engine.url.database).resolve():
        raise ValueError("Source and destination must differ")
    connection = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    created = []
    try:
        # A consistent recovery copy, including WAL pages; source is never mutated.
        backup_dir = Path(current_app.config.get("MIGRATION_BACKUP_DIR", Path(current_app.instance_path) / "migration_backups"))
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        backup = backup_dir / f"legacy-{identifier()}.sqlite"
        descriptor = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
        with sqlite3.connect(backup) as target:
            connection.backup(target)
        users = connection.execute("SELECT id, username, password FROM users").fetchall()
        for row in users:
            db.session.add(User(id=row["id"], username=row["username"], password=row["password"], role="patient"))
        db.session.flush()
        cipher = get_cipher(method=method, key=encryption_key)
        records = connection.execute("SELECT * FROM stroke_records").fetchall()
        for row in records:
            if row["user_id"] is None:
                raise ValueError("Guest records require an explicit ownership decision before import")
            inputs = json.loads(cipher.decrypt(row["encrypted_payload"]))
            result = calculate(inputs)
            risk = float(row["risk_score"])
            if not math.isfinite(risk) or not 0 <= risk <= 1:
                raise ValueError("Invalid legacy risk score")
            result["prob"] = risk
            item = Assessment(id=identifier(), patient_id=row["user_id"], model_version="legacy-import-v1",
                              created_at=datetime.fromisoformat(row["created_at"]))
            plaintext = canonical(dict(inputs=inputs, result=result, legacy_record_id=row["id"]))
            item.envelope = current_app.extensions["cipher"].encrypt(plaintext, item.id, item.patient_id, "assessment")
            restored = current_app.extensions["cipher"].decrypt(item.envelope, item.id, item.patient_id, "assessment")
            if restored != plaintext:
                raise ValueError("Assessment migration validation failed")
            db.session.add(item)
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        documents = connection.execute("SELECT * FROM private_documents").fetchall() if "private_documents" in tables else []
        if documents and (not master_key or not upload_dir):
            raise ValueError("Legacy documents require LEGACY_MASTER_KEY and --legacy-upload-dir")
        for row in documents:
            root = Path(upload_dir).resolve()
            path = (root / row["encrypted_filepath"]).resolve()
            if root not in path.parents:
                raise ValueError("Unsafe legacy file reference")
            dek = AES(master_key).decrypt(row["wrapped_key"])
            plaintext = AES(dek).decrypt_bytes(path.read_bytes())
            item = store_document(row["user_id"], plaintext, row["filename"], "supplemental")
            created.append(item)
            from services.document_service import read_document
            if read_document(item) != plaintext:
                raise ValueError("Document migration validation failed")
        db.session.add(SchemaMigration(version="legacy_import_v1"))
        audit("migration.legacy_imported")
        db.session.commit()
        return len(records)
    except Exception:
        db.session.rollback()
        for item in created:
            remove_object(item)
        raise
    finally:
        connection.close()
