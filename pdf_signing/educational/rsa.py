"""Educational RSA-SHA256 signing primitives used by the PDF workflow."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


SHA256_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)


def public_key_fingerprint(public_pem: bytes) -> str:
    public_key: Any = serialization.load_pem_public_key(public_pem)
    canonical_pem = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(canonical_pem).hexdigest()


def public_pem_from_private(private_pem: bytes) -> bytes:
    private_key: Any = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Kunci privat bukan kunci RSA.")
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _encoded_digest(digest: bytes, modulus_bytes: int) -> bytes:
    if len(digest) != hashlib.sha256().digest_size:
        raise ValueError("Digest harus berupa SHA-256.")

    digest_info = SHA256_DIGEST_INFO_PREFIX + digest
    padding_length = modulus_bytes - len(digest_info) - 3
    if padding_length < 8:
        raise ValueError("Ukuran kunci RSA terlalu kecil.")

    return b"\x00\x01" + (b"\xff" * padding_length) + b"\x00" + digest_info


def sign_digest(private_pem: bytes, digest: bytes) -> bytes:
    """Create an RSASSA-PKCS1-v1_5 signature using modular exponentiation."""
    private_key: Any = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Kunci privat bukan kunci RSA.")

    numbers = private_key.private_numbers()
    encoded = _encoded_digest(digest, (numbers.public_numbers.n.bit_length() + 7) // 8)
    signature_value = pow(int.from_bytes(encoded, "big"), numbers.d, numbers.public_numbers.n)
    return signature_value.to_bytes((numbers.public_numbers.n.bit_length() + 7) // 8, "big")


def verify_digest(public_pem: bytes, digest: bytes, signature: bytes) -> bool:
    """Verify RSASSA-PKCS1-v1_5 with a public RSA key and SHA-256 digest."""
    public_key: Any = serialization.load_pem_public_key(public_pem)
    if not isinstance(public_key, rsa.RSAPublicKey):
        return False

    numbers = public_key.public_numbers()
    modulus_bytes = (numbers.n.bit_length() + 7) // 8
    if len(signature) != modulus_bytes:
        return False

    signature_value = int.from_bytes(signature, "big")
    if signature_value >= numbers.n:
        return False

    recovered = pow(signature_value, numbers.e, numbers.n).to_bytes(modulus_bytes, "big")
    try:
        expected = _encoded_digest(digest, modulus_bytes)
    except ValueError:
        return False
    return hmac.compare_digest(recovered, expected)