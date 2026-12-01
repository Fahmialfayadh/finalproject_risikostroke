"""Version 2 persistence. Health inputs and computed results live only in envelopes."""
from datetime import datetime, timezone
from uuid import uuid4

from db.base import db


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def identifier():
    return str(uuid4())


class Assessment(db.Model):
    __tablename__ = "assessments"
    id = db.Column(db.String(36), primary_key=True, default=identifier)
    patient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    envelope = db.Column(db.Text, nullable=False)
    model_version = db.Column(db.String(80), nullable=False)
    version = db.Column(db.Integer, nullable=False, default=1)
    created_at = db.Column(db.DateTime, nullable=False, default=now)


class Document(db.Model):
    __tablename__ = "documents"
    id = db.Column(db.String(36), primary_key=True, default=identifier)
    patient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    object_type = db.Column(db.String(30), nullable=False)
    safe_display_name = db.Column(db.String(255), nullable=False)
    encrypted_storage_ref = db.Column(db.String(80), nullable=False, unique=True)
    envelope = db.Column(db.Text, nullable=False)
    version = db.Column(db.Integer, nullable=False, default=1)
    created_at = db.Column(db.DateTime, nullable=False, default=now)


class IssuerKey(db.Model):
    __tablename__ = "issuer_keys"
    key_id = db.Column(db.String(80), primary_key=True)
    public_certificate = db.Column(db.Text, nullable=False)
    public_fingerprint = db.Column(db.String(64), nullable=False, unique=True)
    status = db.Column(db.String(20), nullable=False, default="active")
    valid_from = db.Column(db.DateTime, nullable=False, default=now)
    retired_at = db.Column(db.DateTime)
    revoked_at = db.Column(db.DateTime)


class Report(db.Model):
    __tablename__ = "reports"
    id = db.Column(db.String(36), primary_key=True, default=identifier)
    assessment_id = db.Column(db.String(36), db.ForeignKey("assessments.id"), nullable=False, unique=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    document_id = db.Column(db.String(36), db.ForeignKey("documents.id"), nullable=False, unique=True)
    issuer_key_id = db.Column(db.String(80), db.ForeignKey("issuer_keys.key_id"), nullable=False)
    issued_at = db.Column(db.DateTime, nullable=False, default=now)
    version = db.Column(db.Integer, nullable=False, default=1)
    business_status = db.Column(db.String(20), nullable=False, default="issued")


class Consultation(db.Model):
    __tablename__ = "consultations"
    id = db.Column(db.String(36), primary_key=True, default=identifier)
    patient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default="active")
    offered_scope = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=now)


class ConsentRequest(db.Model):
    __tablename__ = "consent_requests"
    id = db.Column(db.String(36), primary_key=True, default=identifier)
    consultation_id = db.Column(db.String(36), db.ForeignKey("consultations.id"), nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    purpose = db.Column(db.String(500), nullable=False)
    requested_expiry = db.Column(db.DateTime, nullable=False)
    allow_download = db.Column(db.Boolean, nullable=False, default=False)
    scope = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="PENDING")
    created_at = db.Column(db.DateTime, nullable=False, default=now)
    decided_at = db.Column(db.DateTime)


class AccessGrant(db.Model):
    __tablename__ = "access_grants"
    id = db.Column(db.String(36), primary_key=True, default=identifier)
    request_id = db.Column(db.String(36), db.ForeignKey("consent_requests.id"), nullable=False, unique=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    allow_download = db.Column(db.Boolean, nullable=False, default=False)
    starts_at = db.Column(db.DateTime, nullable=False, default=now)
    expires_at = db.Column(db.DateTime, nullable=False)
    revoked_at = db.Column(db.DateTime)


class GrantResource(db.Model):
    __tablename__ = "grant_resources"
    id = db.Column(db.Integer, primary_key=True)
    grant_id = db.Column(db.String(36), db.ForeignKey("access_grants.id"), nullable=False, index=True)
    resource_type = db.Column(db.String(20), nullable=False)
    resource_id = db.Column(db.String(36), nullable=False)
    resource_version = db.Column(db.Integer, nullable=False)
    __table_args__ = (db.UniqueConstraint("grant_id", "resource_type", "resource_id"),)


class AuditEvent(db.Model):
    __tablename__ = "audit_events"
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    action = db.Column(db.String(80), nullable=False)
    resource_type = db.Column(db.String(30))
    resource_id = db.Column(db.String(80))
    outcome = db.Column(db.String(20), nullable=False)
    request_id = db.Column(db.String(36), nullable=False)
    occurred_at = db.Column(db.DateTime, nullable=False, default=now)


class RateBucket(db.Model):
    __tablename__ = "rate_buckets"
    key = db.Column(db.String(64), primary_key=True)
    window = db.Column(db.Integer, nullable=False)
    count = db.Column(db.Integer, nullable=False)


class SchemaMigration(db.Model):
    __tablename__ = "schema_migrations"
    version = db.Column(db.String(80), primary_key=True)
    applied_at = db.Column(db.DateTime, nullable=False, default=now)
