"""AES-GCM envelopes with independently wrapped object keys and immutable AAD."""
import base64
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def b64(value):
    return base64.b64encode(value).decode("ascii")


def unb64(value):
    return base64.b64decode(value, validate=True)


class EnvelopeCipher:
    def __init__(self, key_store):
        self.keys = key_store

    @staticmethod
    def aad(object_id, owner_id, object_type, version=1):
        return canonical(dict(object_id=object_id, owner_id=owner_id,
                              object_type=object_type, format_version=version))

    def encrypt(self, plaintext, object_id, owner_id, object_type):
        dek, nonce = os.urandom(32), os.urandom(12)
        ciphertext = AESGCM(dek).encrypt(nonce, plaintext, self.aad(object_id, owner_id, object_type))
        return canonical(dict(version=1, algorithm="AES-256-GCM", kek_id=self.keys.kek_id,
                              nonce=b64(nonce), ciphertext=b64(ciphertext),
                              wrapped_dek=b64(aes_key_wrap(self.keys.kek(), dek)))).decode()

    def decrypt(self, envelope, object_id, owner_id, object_type):
        value = json.loads(envelope)
        if value["version"] != 1 or value["algorithm"] != "AES-256-GCM":
            raise ValueError("Unsupported envelope")
        dek = aes_key_unwrap(self.keys.kek(value["kek_id"]), unb64(value["wrapped_dek"]))
        nonce = unb64(value["nonce"])
        if len(dek) != 32 or len(nonce) != 12:
            raise ValueError("Invalid envelope")
        return AESGCM(dek).decrypt(nonce, unb64(value["ciphertext"]), self.aad(object_id, owner_id, object_type))

    def rewrap(self, envelope):
        value = json.loads(envelope)
        if value["version"] != 1 or value["algorithm"] != "AES-256-GCM":
            raise ValueError("Unsupported envelope")
        dek = aes_key_unwrap(self.keys.kek(value["kek_id"]), unb64(value["wrapped_dek"]))
        value.update(kek_id=self.keys.kek_id, wrapped_dek=b64(aes_key_wrap(self.keys.kek(), dek)))
        return canonical(value).decode()
