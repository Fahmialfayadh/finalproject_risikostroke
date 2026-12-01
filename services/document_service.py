import io
import json
import os
from pathlib import Path
from flask import abort, current_app
from pypdf import PdfReader
from werkzeug.utils import secure_filename
from db.base import db
from models import Document
from models.healthcare import identifier
from services.audit_service import audit


def storage():
    path = Path(current_app.config["ENCRYPTED_STORAGE_DIR"])
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def store_document(patient_id, data, name, object_type="supplemental"):
    item = Document(id=identifier(), patient_id=patient_id, object_type=object_type,
                    safe_display_name=secure_filename(name)[:200] or "document.pdf",
                    encrypted_storage_ref=f"{identifier()}.enc")
    envelope = json.loads(current_app.extensions["cipher"].encrypt(
        data, item.id, patient_id, object_type))
    # Keep ciphertext on disk; envelope in DB contains only nonce, tag and wrapped key metadata.
    ciphertext = envelope.pop("ciphertext")
    item.envelope = json.dumps(envelope)
    path = storage() / item.encrypted_storage_ref
    with path.open("xb") as handle:
        os.chmod(path, 0o600)
        handle.write(ciphertext.encode("ascii"))
    db.session.add(item)
    return item


def remove_object(item):
    (storage() / item.encrypted_storage_ref).unlink(missing_ok=True)


def read_document(item):
    envelope = json.loads(item.envelope)
    envelope["ciphertext"] = (storage() / item.encrypted_storage_ref).read_text("ascii")
    return current_app.extensions["cipher"].decrypt(
        json.dumps(envelope), item.id, item.patient_id, item.object_type)


def validate_pdf(data):
    if not data or len(data) > current_app.config["MAX_PDF_BYTES"]:
        abort(400, "Empty or oversized PDF")
    if not data.startswith(b"%PDF-"):
        abort(400, "Only PDF documents are supported")
    try:
        reader = PdfReader(io.BytesIO(data), strict=True)
        if reader.is_encrypted or not 1 <= len(reader.pages) <= 100:
            raise ValueError()
    except Exception:
        abort(400, "Malformed, encrypted or excessive PDF")


def upload(patient, upload):
    if not upload:
        abort(400, "PDF document required")
    data = upload.read(current_app.config["MAX_PDF_BYTES"] + 1)
    validate_pdf(data)
    item = store_document(patient.id, data, upload.filename)
    try:
        audit("document.uploaded", "document", item.id)
        db.session.commit()
    except Exception:
        db.session.rollback()
        remove_object(item)
        raise
    return item
