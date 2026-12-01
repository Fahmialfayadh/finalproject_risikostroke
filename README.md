# Stroke Risk Assessment — Architecture v2

Flask academic prototype based on [architecture_v2.md](docs/architecture_v2.md). Patients create assessments, obtain automatically signed application reports, and approve access to selected records for verified doctors. The trusted backend decrypts authorized records. Risk estimates are not medical diagnoses.

## Run in conda `collage`

```bash
conda activate collage
python -m pip install -r requirements-dev.txt
python scripts/setup_local.py
python app.py
```

Open http://127.0.0.1:5000. The setup command creates a random session secret, an independent AES wrapping key and an encrypted RSA issuer private key. Keys live in `~/.local/share/risikostroke-v2/keys`, outside the repository; `.env` has mode 0600. It refuses to overwrite existing keys/configuration. For existing configuration, fill in `.env.example` manually. Do not commit secrets or use the local HTTP configuration in production: set `COOKIE_SECURE=true` behind HTTPS.

The application uses **`instance/stroke_v2.db`** and `instance/encrypted_v2/`. The original `instance/stroke.db` is preserved and is not automatically opened or modified. Startup fails if security configuration/key material is absent, invalid, or insecurely permissioned. Do not point v2 directly at the legacy database.

## Patient → doctor workflow

1. Register a patient account (password at least 10 characters), sign in, and submit a validated assessment. The server calculates and saves an immutable encrypted snapshot including inputs, risk score, categories and feature contributions.
2. Open the result or history and select **Unduh laporan resmi**. Only the persisted snapshot is used. The application signs the generated PDF, verifies it, then encrypts and stores it. Repeated issuance/download returns the same report. Corrections require a new assessment.
3. Provision privileged accounts using deployment commands; these roles cannot be assigned by public registration:

   ```bash
   flask --app app create-account --username operator --role admin
   flask --app app create-account --username doctor1 --role doctor --professional-reference REGISTRATION-REFERENCE
   ```

   Passwords are prompted without echo. The administrator checks the doctor's professional reference and verifies the account in `/admin`. Admin has audit metadata and account verification; no permission to read patient health records.
4. In **Konsultasi & Akses**, the patient enters the verified doctor's exact username and selects the records the doctor may request. An invitation does not grant access.
5. The doctor signs in, selects specific offered records, states a purpose, sets expiry (UTC, up to 30 days), and requests preview/download permissions. The patient reviews the doctor, reference, exact resource versions, purpose, expiry and download policy before approving or rejecting.
6. Every preview/API/file/download checks the current grant. Revocation, expiry, doctor suspension or removal of verification blocks subsequent access. New assessments/reports require fresh consent. Preview bytes and completed downloads can be copied and cannot be recalled.

Supplemental PDF uploads are encrypted patient documents. They are never signed or represented as application-issued reports. Manual PEM generation/upload, ciphertext delivery and unlock endpoints have been retired.

## Security and implementation

- AES-256-GCM per object, fresh 32-byte DEK and 12-byte nonce; immutable object/owner/type/version AAD. AES-KW protects DEKs using a separate KEK. The database has no raw DEKs or plaintext risk scores in v2 records.
- Issuer RSA-2048/SHA-256 CMS PDF signatures use maintained [pyHanko signing APIs](https://docs.pyhanko.eu/en/latest/lib-guide/signing.html). The former mathematical RSA/CMS/PDF implementation is isolated in `pdf_signing/educational/`, exercised only as an educational fixture.
- Verification requires full-file signed coverage and separately checks the exact issuer certificate fingerprint, registry status and current certificate validity. Unknown, expired and revoked issuers are not trusted. Appended data is rejected. Self-signed certificate trust must be established over an authenticated channel; `signingTime` is not a trusted timestamp. See [pyHanko validation concepts](https://docs.pyhanko.eu/en/latest/lib-guide/validation/status.html).
- `POST /reports/verify` is bounded, processes uploads transiently without saving them to application storage, and discloses upload to the server. It returns `VALID_TRUSTED`, `VALID_UNTRUSTED`, `INVALID` or `INDETERMINATE` with policy details. Public certificates remain available at `/issuer/certificates/{key_id}`.
- All browser/API mutations require CSRF, including login, registration and logout. Obtain a session token using `GET /auth/csrf` and send it as `X-CSRF-Token` for JSON requests. There is no cookie-token exemption for JSON. Session cookies are HttpOnly/SameSite Lax, Secure by default. Sensitive responses use `Cache-Control: no-store`.
- SQLite foreign keys, unique assessment/report association and conditional consent transitions protect persistence. Concurrent report issuance is idempotent and removes losing artifacts. Persistent per-IP POST rate buckets enforce 10 authentication writes/minute and 60 other writes/minute across workers. Do not trust forwarded client IPs without a separately configured trusted proxy.
- SQLite is the supported database for this prototype; adapting rate-limit upserts/migrations is required before switching database engines. HTTP, services, crypto and persistence have separate modules. `migrations/v2.py` bootstraps fresh v2 databases and records the schema version; subsequent schema revisions need explicit migrations rather than assuming `create_all` alters columns.

## Legacy migration

Stop the old app. Securely back up the old database, uploads and actual legacy keys. Target a fresh, configured v2 database without accounts or assessments. Provide the **actual historical algorithm and keys**; no fallback/default key is inferred.

```bash
# Set LEGACY_ENCRYPTION_KEY securely in your shell (do not commit it).
# Also set LEGACY_MASTER_KEY if there are encrypted legacy documents.
flask --app app migrate-legacy /absolute/path/to/stroke.db --method AES --legacy-upload-dir /absolute/path/to/legacy/uploads
```

Supported legacy assessment ciphers: AES-CBC, DES and RC4, matching the old implementation. The importer opens the source read-only, creates a consistent restricted backup under `instance/migration_backups/`, copies patient accounts and original timestamps, encrypts inputs and the historical risk score, and round-trips new authenticated ciphertext before committing. Imported model versions are explicitly labeled `legacy-import-v1`. Existing user-signed PDFs remain supplemental documents, never trusted application reports. Old broad approvals, shared bundles and public account keys are not carried forward; patients must provide new scoped consent. Guest records with no owner cause a controlled stop and require an ownership decision. On failure the destination transaction rolls back and imported encrypted objects are cleaned up; the original and recovery backup remain.

Legacy encryption was not authenticated, so successful decryption cannot by itself establish historical authenticity. Preserve originals and compare recovery data before switching users. Migration does not promote any old account to administrator.

## Key rotation and recovery

Keep encrypted database/object backups and separately secured, recoverable key-store backups, including historical KEKs, issuer public certificates and the key passphrase/session configuration. Treat legacy backups as sensitive because legacy scores remain plaintext. Restore the database, encrypted objects and matching key IDs together. Loss of the KEK makes ciphertext unrecoverable.

To rotate an issuer, stop workers, provision a new ID in the existing external key store using `python manage.py --key-dir /absolute/key/directory --issuer-id issuer-v2 --kek-id kek-v1`, update `ISSUER_KEY_ID` and restart. Supply the intended passphrase through a protected environment or prompt. Startup registers the new certificate and retires the old issuer; public certificates and old immutable reports remain available. Do not reuse key IDs. To revoke a compromised issuer: `flask --app app revoke-issuer issuer-v1`, then provision/configure a new issuer before restarting. Offline verifiers need the updated trusted issuer/revocation policy.

For KEK rotation provision a fresh KEK ID (the same provisioning command can create one while provisioning a new issuer), retain old `.kek` files, update `KEK_ID`, then run `flask --app app rewrap-deks`. This rewraps DEKs without re-encrypting objects. Keep old KEKs until all retained backups using them expire.

For crash leftovers, stop web workers and run `flask --app app cleanup-orphans` before restarting. Do not run this command concurrently with uploads or report issuance. Configure backup retention, disk monitoring, TLS and key access restrictions separately. Optional RSA-OAEP recipient bundles are intentionally omitted from the baseline; add them only if the academic rubric requires that extension.

## Validation

```bash
conda activate collage
python -m pytest -q
```

Tests use disposable databases/keys, not the original database. They cover encrypted snapshots, modified ciphertext/AAD, ownership and privilege escalation, verified doctor connections, pending/rejected/exact consent scopes, expiry/revocation, preview vs. download permissions, CSRF, request bounds/rate limits, trusted/unknown/tampered PDF signatures, concurrent immutable issuance, issuer/KEK rotation, actual legacy cipher migration, and backup/restore. If `pdfsig` is installed, interoperability is checked separately from certificate trust. Production clinical, privacy, legal and operational review remains outside this academic prototype.

For Docker, provision host keys first, set `.env` to the external key directory, then `docker compose up --build`. The key directory is mounted read-only at `/run/stroke-keys`; `instance/` remains persistent. Existing database/uploads are excluded from image builds. Gunicorn runs the application factory with debug disabled.
