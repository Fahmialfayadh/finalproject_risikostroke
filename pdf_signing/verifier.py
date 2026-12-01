"""Offline verification: full-file coverage and pinned issuer certificate policy."""
import io
from datetime import datetime, timezone
from hashlib import sha256

from cryptography import x509
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator import ValidationContext


def verify_report(data, issuers):
    try:
        reader = PdfFileReader(io.BytesIO(data), strict=True)
        signatures = reader.embedded_signatures
        if len(signatures) != 1:
            return dict(status="INDETERMINATE", reason="Exactly one signature is required")
        signature = signatures[0]
        certificate = signature.signer_cert
        fingerprint = sha256(certificate.dump()).hexdigest()
        issuer = next((item for item in issuers if item.public_fingerprint == fingerprint), None)
        # Embedded certificates establish mathematical validity, never issuer trust.
        context = ValidationContext(trust_roots=[certificate], allow_fetching=False,
                                    revocation_mode="soft-fail")
        status = validate_pdf_signature(signature, signer_validation_context=context)
        if not status.intact or not status.valid or status.coverage != SignatureCoverageLevel.ENTIRE_FILE:
            return dict(status="INVALID", reason="Signature, digest or full-file coverage failed")
        cert = x509.load_der_x509_certificate(certificate.dump())
        timestamp = datetime.now(timezone.utc)
        in_period = cert.not_valid_before_utc <= timestamp <= cert.not_valid_after_utc
        trusted = issuer is not None and issuer.status in {"active", "retired"} and not issuer.revoked_at and in_period
        return dict(status="VALID_TRUSTED" if trusted else "VALID_UNTRUSTED",
                    cryptographically_valid=True, full_document_coverage=True,
                    certificate_valid_now=in_period, issuer_key_id=issuer.key_id if issuer else None,
                    issuer_status=issuer.status if issuer else "unknown",
                    subject=cert.subject.rfc4514_string(), fingerprint=fingerprint,
                    reason="Pinned issuer policy" if trusted else "Unknown, expired or revoked issuer",
                    timestamp_trusted=False)
    except NotImplementedError:
        return dict(status="INDETERMINATE", reason="Unsupported signature format")
    except Exception:
        return dict(status="INVALID", reason="Malformed PDF or failed signature validation")
