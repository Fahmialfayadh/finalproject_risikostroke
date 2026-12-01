"""One-time local setup: durable keys outside the checkout and ignored .env."""
import argparse
import os
import secrets
import sys
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY))
from manage import provision


def setup(directory):
    destination = REPOSITORY / ".env"
    if destination.exists():
        raise ValueError(".env already exists; configure it explicitly instead of overwriting secrets")
    passphrase = secrets.token_urlsafe(48)
    fingerprint = provision(directory, passphrase)
    contents = (f"SECRET_KEY={secrets.token_urlsafe(48)}\nKEY_STORE_DIR={Path(directory).resolve()}\n"
                f"KEY_PASSPHRASE={passphrase}\nKEK_ID=kek-v1\nISSUER_KEY_ID=issuer-v1\n"
                "DATABASE_URL=sqlite:///stroke_v2.db\nCOOKIE_SECURE=false\n")
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(contents)
    print("Local configuration created. Original instance/stroke.db is unchanged.")
    print(f"Key directory: {Path(directory).resolve()}")
    print(f"Issuer certificate SHA-256: {fingerprint}")
    print("Back up this directory and .env securely. COOKIE_SECURE=false is only for local HTTP.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-dir", type=Path, default=Path.home() / ".local/share/risikostroke-v2/keys")
    arguments = parser.parse_args()
    setup(arguments.key_dir)
