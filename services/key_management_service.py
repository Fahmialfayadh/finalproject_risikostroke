"""Restricted file key store for the local trusted-server prototype."""
import os
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


class KeyStore:
    def __init__(self, directory, kek_id, issuer_id, passphrase):
        self.directory = Path(directory).resolve()
        repository = Path(__file__).resolve().parents[1]
        if self.directory == repository or repository in self.directory.parents:
            raise ValueError("KEY_STORE_DIR must be outside the repository")
        self.restricted(self.directory)
        self.kek_id, self.issuer_id = kek_id, issuer_id
        self.passphrase = passphrase.encode()
        if len(self.passphrase) < 16:
            raise ValueError("KEY_PASSPHRASE must contain at least 16 characters")
        self.kek()
        key_path = self.path(f"{self.identifier(issuer_id)}.key.pem")
        self.restricted(key_path)
        key = serialization.load_pem_private_key(key_path.read_bytes(), self.passphrase)
        cert = x509.load_pem_x509_certificate(self.certificate_path().read_bytes())
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("Issuer key must be RSA with at least 2048 bits")
        if key.public_key().public_numbers() != cert.public_key().public_numbers():
            raise ValueError("Issuer certificate and private key do not match")

    @staticmethod
    def identifier(value):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value or ""):
            raise ValueError("Invalid key ID")
        return value

    def path(self, name):
        return self.directory / name

    @staticmethod
    def restricted(path):
        if os.name == "posix" and path.stat().st_mode & 0o077:
            raise ValueError(f"Key file permissions must be 0600: {path.name}")

    def kek(self, key_id=None):
        path = self.path(f"{self.identifier(key_id or self.kek_id)}.kek")
        self.restricted(path)
        key = path.read_bytes()
        if len(key) != 32:
            raise ValueError("KEK must be exactly 32 random bytes")
        return key

    def certificate_path(self):
        return self.path(f"{self.identifier(self.issuer_id)}.cert.pem")

    def signer(self):
        from pyhanko.sign.signers import SimpleSigner
        signer = SimpleSigner.load(str(self.path(f"{self.issuer_id}.key.pem")),
                                   str(self.certificate_path()), key_passphrase=self.passphrase)
        if signer is None:
            raise ValueError("Unable to load issuer signer")
        return signer

    def register_issuer(self):
        from db.base import db
        from sqlalchemy import text
        from models import IssuerKey
        from models.healthcare import now
        if db.engine.dialect.name == "sqlite" and not db.session().in_transaction():
            db.session.execute(text("BEGIN IMMEDIATE"))
        cert_bytes = self.certificate_path().read_bytes()
        cert = x509.load_pem_x509_certificate(cert_bytes)
        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        row = db.session.get(IssuerKey, self.issuer_id)
        if row:
            if row.public_fingerprint != fingerprint or row.status != "active":
                raise ValueError("Issuer ID is changed, retired or revoked")
        else:
            for previous in db.session.query(IssuerKey).filter_by(status="active"):
                previous.status, previous.retired_at = "retired", now()
            db.session.add(IssuerKey(key_id=self.issuer_id, public_certificate=cert_bytes.decode(),
                                     public_fingerprint=fingerprint))
            db.session.commit()
