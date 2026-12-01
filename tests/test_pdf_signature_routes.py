import io
import shutil
import sys
import subprocess
import types
from pathlib import Path

import pytest
from flask import Flask
from pypdf import PdfReader
from reportlab.pdfgen import canvas

if "stroke_calc" not in sys.modules:
    stroke_calc_stub = types.ModuleType("stroke_calc")
    stroke_calc_stub.calc = lambda *_args, **_kwargs: None
    sys.modules["stroke_calc"] = stroke_calc_stub

from db.base import db
from crypto import generate_rsa_keys
from models import PrivateDocument, User
from routes.share import share_bp


@pytest.fixture
def signing_client(tmp_path):
    app = Flask(
        __name__,
        instance_path=str(tmp_path),
        template_folder="../templates",
    )
    app.config.update(
        SECRET_KEY="test-secret",
        SQLALCHEMY_DATABASE_URI="sqlite://",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        TESTING=True,
    )

    @app.context_processor
    def inject_test_translation():
        return {"t": lambda key: key, "lang": "id"}

    db.init_app(app)
    app.register_blueprint(share_bp)

    with app.app_context():
        db.create_all()
        user = User(username="pdf-owner", password="unused")
        db.session.add(user)
        db.session.commit()
        user_id = user.id

    client = app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = user_id
    yield app, client, user_id
    with app.app_context():
        db.session.remove()
        db.drop_all()


def _sample_pdf() -> bytes:
    buffer = io.BytesIO()
    pdf_canvas = canvas.Canvas(buffer)
    pdf_canvas.drawString(72, 720, "Stroke report")
    pdf_canvas.save()
    return buffer.getvalue()


def test_document_can_be_signed_and_verified(signing_client):
    app, client, user_id = signing_client

    key_response = client.post("/share/keys/generate")
    assert key_response.status_code == 200
    assert b"PRIVATE KEY" in key_response.data
    with client.session_transaction() as session:
        assert "pending_pem" not in session

    upload_response = client.post(
        "/share/documents/upload",
        data={"document": (io.BytesIO(_sample_pdf()), "report.pdf", "application/pdf")},
        content_type="multipart/form-data",
    )
    assert upload_response.status_code == 302
    with app.app_context():
        document = db.session.query(PrivateDocument).filter_by(user_id=user_id).one()
        document_id = document.id

    sign_response = client.post(
        f"/share/documents/{document_id}/sign",
        data={"private_key": (io.BytesIO(key_response.data), "owner_private.pem")},
        content_type="multipart/form-data",
    )
    assert sign_response.status_code == 200
    assert sign_response.mimetype == "application/pdf"
    signature_fields = PdfReader(io.BytesIO(sign_response.data)).get_fields() or {}
    signature_field = next(
        field["/V"]
        for field in signature_fields.values()
        if str(field.get("/FT")) == "/Sig"
    )
    assert str(signature_field["/SubFilter"]) == "/adbe.pkcs7.detached"

    pdfsig = shutil.which("pdfsig")
    if pdfsig:
        signed_path = Path(app.instance_path) / "signed-for-pdfsig.pdf"
        signed_path.write_bytes(sign_response.data)
        external_result = subprocess.run(
            [pdfsig, str(signed_path)], capture_output=True, text=True, check=False
        )
        assert "Signature is Valid" in external_result.stdout + external_result.stderr

    verify_response = client.post(
        "/share/documents/verify",
        data={"signed_pdf": (io.BytesIO(sign_response.data), "report_signed.pdf")},
        content_type="multipart/form-data",
    )
    assert verify_response.status_code == 302
    page_response = client.get("/share/documents")
    assert b"Tanda tangan valid" in page_response.data
    assert b"Kunci terdaftar pada akun ini" in page_response.data

    tampered_pdf = sign_response.data.replace(b"/UseNone", b"/UseNonE")
    assert tampered_pdf != sign_response.data
    verify_response = client.post(
        "/share/documents/verify",
        data={"signed_pdf": (io.BytesIO(tampered_pdf), "tampered.pdf")},
        content_type="multipart/form-data",
    )
    assert verify_response.status_code == 302
    page_response = client.get("/share/documents")
    assert b"Tanda tangan tidak valid" in page_response.data


def test_signing_rejects_a_private_key_from_another_account(signing_client):
    app, client, user_id = signing_client
    client.post("/share/keys/generate")
    client.post(
        "/share/documents/upload",
        data={"document": (io.BytesIO(_sample_pdf()), "report.pdf", "application/pdf")},
        content_type="multipart/form-data",
    )
    with app.app_context():
        document = db.session.query(PrivateDocument).filter_by(user_id=user_id).one()
        document_id = document.id

    _, unrelated_private_key = generate_rsa_keys(2048)
    response = client.post(
        f"/share/documents/{document_id}/sign",
        data={"private_key": (io.BytesIO(unrelated_private_key.encode("ascii")), "other.pem")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 302
    page_response = client.get("/share/documents")
    assert b"Private key tidak cocok dengan akun ini" in page_response.data