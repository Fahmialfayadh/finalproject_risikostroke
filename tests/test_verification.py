import io
from db.base import db
from models import IssuerKey
from manage import provision
from services.key_management_service import KeyStore
from pdf_signing.signer import sign_report
from pdf_signing.verifier import verify_report
from tests.helpers import assessment, as_user, post, sample_pdf


def test_unknown_signer_never_counts_as_trusted(app, tmp_path):
    provision(tmp_path / "unknown", "unknown-passphrase-123")
    keys = KeyStore(tmp_path / "unknown", "kek-v1", "issuer-v1", "unknown-passphrase-123")
    pdf = sign_report(sample_pdf(), keys)
    with app.app_context():
        result = verify_report(pdf, db.session.query(IssuerKey).all())
        assert result["status"] == "VALID_UNTRUSTED"


def test_tampering_and_appended_bytes_are_invalid(app):
    pdf = sign_report(sample_pdf(), app.extensions["key_store"])
    with app.app_context():
        issuers = db.session.query(IssuerKey).all()
        assert verify_report(pdf, issuers)["status"] == "VALID_TRUSTED"
        changed = pdf.replace(b"Supplemental", b"Tampered____")
        # ReportLab compresses content; a signed PDF metadata byte is always available.
        if changed == pdf:
            changed = pdf.replace(b"/Type /Catalog", b"/Type /CATALOG", 1)
        assert changed != pdf
        assert verify_report(changed, issuers)["status"] == "INVALID"
        assert verify_report(pdf + b"\n% unauthorized appended data", issuers)["status"] == "INVALID"
        assert verify_report(b"not a PDF", issuers)["status"] == "INVALID"


def test_issuer_rotation_preserves_old_trust_and_revocation_denies_it(app):
    old_pdf = sign_report(sample_pdf(), app.extensions["key_store"])
    keys = app.extensions["key_store"]
    provision(keys.directory, "test-passphrase-long-enough", issuer_id="issuer-v2", kek_id="kek-v1")
    next_keys = KeyStore(keys.directory, "kek-v1", "issuer-v2", "test-passphrase-long-enough")
    with app.app_context():
        next_keys.register_issuer()
        assert db.session.get(IssuerKey, "issuer-v1").status == "retired"
        assert verify_report(old_pdf, db.session.query(IssuerKey).all())["status"] == "VALID_TRUSTED"
        new_pdf = sign_report(sample_pdf(), next_keys)
        assert verify_report(new_pdf, db.session.query(IssuerKey).all())["issuer_key_id"] == "issuer-v2"
        db.session.get(IssuerKey, "issuer-v1").status = "revoked"
        db.session.commit()
        assert verify_report(old_pdf, db.session.query(IssuerKey).all())["status"] == "VALID_UNTRUSTED"


def test_bounded_malformed_upload_and_upload_is_not_report(app, client, accounts):
    as_user(client, accounts["patient"])
    assert post(client, "/documents", data={"document": (io.BytesIO(b"not-pdf"), "fake.pdf")}).status_code == 400
    assert post(client, "/reports/verify", data={"signed_pdf": (io.BytesIO(b"%PDF-broken"), "fake.pdf")}).status_code == 400
    app.config["MAX_PDF_BYTES"] = 100
    assert post(client, "/documents", data={"document": (io.BytesIO(sample_pdf()), "large.pdf")}).status_code == 400
    app.config["MAX_CONTENT_LENGTH"] = 200
    assert post(client, "/documents", data={"document": (io.BytesIO(b"a" * 1000), "large.pdf")}).status_code == 413
