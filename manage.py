"""Deployment-only key/account provisioning and recovery commands."""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def provision(directory, passphrase, issuer_id="issuer-v1", kek_id="kek-v1", issuer_name="Stroke Risk Assessment Application"):
    from services.key_management_service import KeyStore
    directory = Path(directory).resolve()
    repository = Path(__file__).resolve().parent
    if directory == repository or repository in directory.parents:
        raise ValueError("Keys must be provisioned outside the repository")
    KeyStore.identifier(issuer_id)
    KeyStore.identifier(kek_id)
    if len(passphrase) < 16:
        raise ValueError("Passphrase must contain at least 16 characters")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    KeyStore.restricted(directory)
    targets = [directory / f"{issuer_id}.key.pem", directory / f"{issuer_id}.cert.pem"]
    if any(path.exists() for path in targets):
        raise ValueError("Issuer ID already exists; choose a new ID for rotation")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)])
    timestamp = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(timestamp - timedelta(minutes=5)).not_valid_after(timestamp + timedelta(days=365))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True,
                        key_encipherment=False, data_encipherment=False, key_agreement=False,
                        key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                   .sign(key, hashes.SHA256()))
    materials = [(targets[0], key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.BestAvailableEncryption(passphrase.encode()))),
                 (targets[1], certificate.public_bytes(serialization.Encoding.PEM))]
    kek_path = directory / f"{kek_id}.kek"
    if not kek_path.exists():
        materials.append((kek_path, os.urandom(32)))
    for path, data in materials:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    return certificate.fingerprint(hashes.SHA256()).hex()


def register_commands(app):
    from db.base import db
    from flask import current_app
    from models import User, IssuerKey, Assessment, Document
    from models.healthcare import now
    from services.audit_service import audit
    from werkzeug.security import generate_password_hash

    @app.cli.command("create-account")
    @click.option("--username", required=True)
    @click.option("--role", type=click.Choice(["admin", "doctor"]), required=True)
    @click.option("--professional-reference", default=None)
    @click.password_option()
    def create_account(username, role, professional_reference, password):
        if not 3 <= len(username) <= 50 or not 10 <= len(password) <= 256 or (role == "doctor" and not professional_reference):
            raise click.ClickException("Invalid username/password or missing doctor reference")
        if db.session.query(User).filter_by(username=username).first():
            raise click.ClickException("Username already exists")
        item = User(username=username, password=generate_password_hash(password), role=role,
                    professional_reference=professional_reference)
        db.session.add(item)
        db.session.flush()
        audit("account.provisioned", "user", item.id)
        db.session.commit()
        click.echo(f"Created {role} account. Doctors require administrator verification.")

    @app.cli.command("revoke-issuer")
    @click.argument("key_id")
    def revoke_issuer(key_id):
        item = db.session.get(IssuerKey, key_id)
        if not item:
            raise click.ClickException("Unknown issuer key")
        item.status, item.revoked_at = "revoked", now()
        audit("issuer.revoked", "issuer", key_id)
        db.session.commit()
        click.echo("Issuer revoked. Configure a newly provisioned key before restarting.")

    @app.cli.command("rewrap-deks")
    def rewrap_deks():
        cipher = current_app.extensions["cipher"]
        for model in (Assessment, Document):
            for item in db.session.query(model):
                item.envelope = cipher.rewrap(item.envelope)
        audit("keys.rewrapped")
        db.session.commit()
        click.echo("DEKs rewrapped; ciphertext unchanged. Retain old keys until backups expire.")

    @app.cli.command("cleanup-orphans")
    def cleanup_orphans():
        from services.document_service import storage
        # Run offline with web workers stopped to avoid racing an issuance transaction.
        referenced = {item.encrypted_storage_ref for item in db.session.query(Document)}
        count = 0
        for path in storage().glob("*.enc"):
            if path.name not in referenced:
                path.unlink()
                count += 1
        click.echo(f"Removed {count} unreferenced encrypted objects.")

    @app.cli.command("migrate-legacy")
    @click.argument("source", type=click.Path(exists=True, dir_okay=False))
    @click.option("--method", required=True, type=click.Choice(["AES", "DES", "RC4"]))
    @click.option("--legacy-upload-dir", type=click.Path(exists=True, file_okay=False))
    def migrate_legacy(source, method, legacy_upload_dir):
        from migrations.legacy import migrate
        try:
            count = migrate(source, method, os.environ.get("LEGACY_ENCRYPTION_KEY"),
                            os.environ.get("LEGACY_MASTER_KEY"), legacy_upload_dir)
        except Exception as error:
            raise click.ClickException("Migration stopped; source preserved. Verify legacy keys, algorithm, files and empty destination.") from error
        click.echo(f"Migrated {count} assessments. Legacy approvals were not imported; request fresh consent.")


@click.command()
@click.option("--key-dir", required=True, type=click.Path())
@click.option("--issuer-id", default="issuer-v1")
@click.option("--kek-id", default="kek-v1")
@click.option("--issuer-name", default="Stroke Risk Assessment Application")
def main(key_dir, issuer_id, kek_id, issuer_name):
    passphrase = os.environ.get("KEY_PASSPHRASE") or click.prompt("Key passphrase", hide_input=True, confirmation_prompt=True)
    fingerprint = provision(key_dir, passphrase, issuer_id, kek_id, issuer_name)
    click.echo(f"Provisioned issuer {issuer_id}. Certificate SHA-256: {fingerprint}")


if __name__ == "__main__":
    main()
