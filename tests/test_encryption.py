import json
import os
from pathlib import Path
import pytest
from cryptography.exceptions import InvalidTag
from crypto.aead import EnvelopeCipher, unb64, b64
from app import create_app


def test_envelopes_are_random_and_authenticate_object_metadata(app):
    cipher = app.extensions["cipher"]
    encrypted = cipher.encrypt(b"sensitive", "object-a", 1, "assessment")
    assert encrypted != cipher.encrypt(b"sensitive", "object-a", 1, "assessment")
    assert cipher.decrypt(encrypted, "object-a", 1, "assessment") == b"sensitive"
    for object_id, owner, kind in [("object-b", 1, "assessment"), ("object-a", 2, "assessment"), ("object-a", 1, "document")]:
        with pytest.raises(InvalidTag):
            cipher.decrypt(encrypted, object_id, owner, kind)
    for field in ("nonce", "ciphertext", "wrapped_dek"):
        value = json.loads(encrypted)
        raw = bytearray(unb64(value[field]))
        raw[0] ^= 1
        value[field] = b64(raw)
        with pytest.raises(Exception):
            cipher.decrypt(json.dumps(value), "object-a", 1, "assessment")


def test_fail_closed_configuration(monkeypatch):
    for name in ("SECRET_KEY", "KEY_STORE_DIR", "KEY_PASSPHRASE", "KEK_ID", "ISSUER_KEY_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("dotenv.load_dotenv", lambda: None)
    with pytest.raises(ValueError, match="Missing required"):
        create_app()


def test_rewrap_and_restore_with_historical_keys(app, tmp_path):
    from services.key_management_service import KeyStore
    keys = app.extensions["key_store"]
    cipher = app.extensions["cipher"]
    envelope = cipher.encrypt(b"historical-data", "a", 1, "assessment")
    path = keys.directory / "kek-v2.kek"
    path.write_bytes(os.urandom(32))
    path.chmod(0o600)
    next_keys = KeyStore(keys.directory, "kek-v2", "issuer-v1", "test-passphrase-long-enough")
    next_cipher = EnvelopeCipher(next_keys)
    rewrapped = next_cipher.rewrap(envelope)
    assert json.loads(rewrapped)["ciphertext"] == json.loads(envelope)["ciphertext"]
    assert next_cipher.decrypt(rewrapped, "a", 1, "assessment") == b"historical-data"
    assert cipher.decrypt(envelope, "a", 1, "assessment") == b"historical-data"
