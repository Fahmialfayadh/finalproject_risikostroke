# Stroke Risk Assessment — Revised System Architecture

**Version:** 2.0 — Proposed Architecture
**Status:** Design proposal, not yet implemented
**Reference:** [Existing PDF Signature Branch](https://github.com/Fahmialfayadh/finalproject_risikostroke/tree/feature/pdf-signature)

## 1. Background

Aplikasi Stroke Risk Assessment merupakan aplikasi untuk melakukan estimasi risiko stroke secara mandiri, menyimpan riwayat pemeriksaan, menghasilkan laporan PDF, dan membagikan informasi kesehatan kepada tenaga kesehatan yang berwenang.

Pada arsitektur sebelumnya, pengguna melakukan pembuatan RSA key pair secara manual, mengunduh private key PEM, mengunggah kembali private key untuk signing atau membuka data, serta mengirim encrypted symmetric key melalui WhatsApp atau email. Alur tersebut berguna sebagai demonstrasi kriptografi, tetapi kurang sesuai dengan kebutuhan pengguna aplikasi kesehatan.

Arsitektur baru mengintegrasikan kriptografi ke dalam workflow bisnis. Pasien berinteraksi dengan pemeriksaan, laporan, dan persetujuan akses; sistem menangani pengelolaan kunci, enkripsi, digital signature, dan validasi akses di belakang layar.

> Prinsip utama: The user should interact with healthcare services, not cryptographic primitives.

Aplikasi menghasilkan estimasi risiko, bukan diagnosis medis. Digital signature membuktikan asal dan integritas laporan, bukan akurasi klinis atau persetujuan dokter.

## 2. Objectives

- Melindungi kerahasiaan data kesehatan dan dokumen yang disimpan.
- Menjaga integritas dan autentisitas laporan PDF yang diterbitkan aplikasi.
- Menyediakan mekanisme pembagian data berdasarkan persetujuan pasien.
- Menghilangkan kebutuhan pengguna untuk mengelola PEM dan ciphertext secara manual.
- Memisahkan fungsi kriptografi dari business logic dan presentation layer.
- Mempertahankan nilai pembelajaran AES, RSA, SHA-256, hybrid encryption, dan PDF digital signature.
- Menyediakan audit trail untuk penerbitan laporan, akses, persetujuan, dan pencabutan akses.

## 3. Scope and Assumptions

Arsitektur menggunakan Flask dan database relasional, mempertahankan model kalkulasi risiko yang tersedia, serta memperbaiki modul keamanan secara bertahap. Sistem merupakan trusted-server architecture: backend diberi kewenangan untuk mendekripsi data ketika diperlukan oleh pengguna yang berhak. Sistem ini bukan end-to-end encryption dan tidak menjanjikan kerahasiaan terhadap backend yang telah dikompromikan.

Dokter merupakan role baru yang harus diverifikasi oleh administrator sebelum dapat meminta akses. Mekanisme verifikasi profesional eksternal belum menjadi bagian dari implementasi awal. Administrator tidak otomatis memiliki hak membaca rekam kesehatan. Untuk prototipe akademis, certificate aplikasi dapat bersifat self-signed dengan public key yang didistribusikan melalui kanal tepercaya. Untuk produksi diperlukan penilaian keamanan, legal, dan klinis terpisah.

## 4. Actors and Roles

| Actor | Responsibilities | Restrictions |
|---|---|---|
| Patient | Pemeriksaan risiko, riwayat, upload dokumen, download laporan, persetujuan akses | Hanya dapat mengakses data milik sendiri dan mengelola consent miliknya |
| Doctor | Meminta akses dengan tujuan konsultasi, membaca data yang disetujui, verifikasi laporan | Harus terverifikasi; tidak dapat mengubah laporan pasien atau mengakses data tanpa grant aktif |
| Administrator | Verifikasi role dokter, pengelolaan akun dan konfigurasi, audit metadata | Tidak otomatis dapat membaca plaintext data kesehatan |
| Application / Report Issuer | Kalkulasi, penerbitan laporan, signing, key management dan enforcement kebijakan | Private signing key hanya dapat digunakan oleh signing service |
| External Verifier | Memverifikasi laporan PDF menggunakan public key aplikasi yang dipercaya | Tidak mendapat hak mengakses database pasien |

Role tidak cukup untuk memberikan akses terhadap data pasien. Setiap request harus memeriksa identitas, ownership atau grant aktif, scope, waktu berlaku, dan status pencabutan akses.

## 5. High-Level Architecture

```mermaid
flowchart TD
    P[Patient] --> API[Flask Application]
    D[Verified Doctor] --> API
    A[Administrator] --> API
    API --> AUTH[Authentication and Authorization]
    AUTH --> RISK[Stroke Risk Service]
    AUTH --> CONSENT[Consent and Sharing Service]
    AUTH --> DOC[Document Service]
    RISK --> REPORT[Report Issuance Service]
    REPORT --> SIGN[PDF Signing Service]
    SIGN --> KEY[Key Management Service]
    REPORT --> DOC
    CONSENT --> DOC
    DOC --> CRYPTO[Encryption Service]
    CRYPTO --> KEY
    CRYPTO --> STORE[(Encrypted File Storage)]
    AUTH --> DB[(Relational Database)]
    CONSENT --> DB
    REPORT --> DB
    API --> AUDIT[(Audit Events)]
    V[External Verifier] --> VERIFY[PDF Verification Service]
    VERIFY --> TRUST[Trusted Issuer Public Keys]
```

### 5.1 Architectural Boundaries

- Routes/controllers: HTTP validation, session handling, status codes and response rendering.
- Services: business rules, authorization, report issuance, consent, and document lifecycle.
- Cryptography: encryption, wrapping, hashing, signing, verification and key lookup.
- Persistence: database models, encrypted objects and audit metadata.
- Key management: isolated interface to a secure key store; no private key in ordinary database columns or browser sessions.

## 6. Cryptographic Design

| Component | Proposed method | Purpose |
|---|---|---|
| Data encryption | AES-256-GCM | Confidentiality and authenticated integrity of stored records and files |
| Data encryption key (DEK) | 32 random bytes from CSPRNG | Separate key per protected object or immutable version |
| Nonce | 96-bit nonce, unique under each DEK | Required for secure GCM operation |
| Key encryption key (KEK) | AES-KW or managed KMS wrapping | Protect stored DEKs; separate from application signing key |
| PDF signature | RSA-2048 minimum with SHA-256 and RSASSA-PKCS1-v1_5 | Compatibility with existing prototype and PDF CMS |
| PDF container | CMS SignedData / adbe.pkcs7.detached | Embedded interoperable signature |
| Certificate | X.509 | Carries issuer public key and identity |
| Optional recipient encryption | RSA-OAEP with SHA-256 and MGF1-SHA-256 | Wrap a dedicated sharing DEK for a recipient, if hybrid RSA sharing is required |
| Password storage | Argon2id or vetted framework password hashing | Password protection, not reversible encryption |
| Transport | HTTPS/TLS | Protect data in transit |

AES-256-GCM and explicit OAEP-SHA256 are target design choices, not claims about existing code. Existing ciphertext must be migrated using its actual legacy algorithm and key configuration. RSA signing keys and recipient encryption keys must be different. RSA is not used to encrypt full PDF files.

For production, use maintained cryptographic libraries rather than manual RSA private exponentiation or custom CMS parsing. Existing educational implementation may be kept as a clearly separated demonstration and interoperability test fixture, not as the production security boundary.

## 7. Key Management Workflow

### 7.1 Application Signing Key

The application has an issuer signing key pair, provisioned once through an administrator deployment procedure or secure key management service, not generated for every patient or report.

1. Generate RSA signing key pair using a secure library or KMS.
2. Issue or provision an X.509 certificate with the application issuer identity.
3. Store private key in a restricted KMS/HSM or, for a local prototype, an encrypted private key file outside the repository with restricted permissions and a securely provided passphrase.
4. Publish the trusted public certificate and its SHA-256 fingerprint through an authenticated issuer channel.
5. Register `key_id`, certificate, status and creation/retirement times.
6. Allow only report issuance service to request signing; do not expose a generic arbitrary-PDF signing endpoint.
7. Rotate keys by assigning a new key ID and preserve historical public certificates for verification.

Private signing keys are never downloaded by patients or doctors. A compromised key must be marked revoked and handled according to issuer policy; a rotated but uncompromised public key remains available for historical verification.

### 7.2 Data Encryption Keys

Each new sensitive record or file version receives an independent random DEK. Encrypt the plaintext using AES-GCM with a unique nonce and authenticated associated data (AAD). AAD includes a canonical encoding of immutable object ID, owner ID, object type and format version. Store ciphertext, nonce, authentication tag, wrapped DEK and KEK ID. Metadata that is not part of AAD must not be assumed authenticated by GCM.

```text
DEK = CSPRNG(32 bytes)
nonce = CSPRNG(12 bytes)
AAD = canonical(object_id, owner_id, object_type, format_version)
ciphertext_and_tag = AES_GCM_Encrypt(DEK, nonce, plaintext, AAD)
wrapped_DEK = KMS_Wrap(KEK_ID, DEK)
```

When reading, authorization must succeed before DEK unwrapping and decryption. Reject invalid tags; never return partially authenticated plaintext. Do not reuse a nonce under a key. For KEK rotation, rewrap DEKs through the key management service instead of unnecessarily decrypting all files. If a DEK is compromised, re-encrypt its data with a fresh DEK and nonce.

### 7.3 Patient and Doctor Keys

The recommended baseline does not require individual RSA keys for patients or doctors. Authentication plus scoped access grants is sufficient for access-controlled server-side decryption. This removes unnecessary cryptographic UX.

If the academic rubric requires asymmetric encryption for sharing, implement the optional hybrid bundle mechanism in Section 11. Do not add individual RSA keys solely to make the feature appear cryptographically complex.

## 8. Stroke Assessment Workflow

```mermaid
sequenceDiagram
    actor P as Patient
    participant A as Flask Backend
    participant R as Risk Service
    participant E as Encryption Service
    participant DB as Database
    P->>A: Submit health information
    A->>A: Authenticate and validate input
    A->>R: Calculate risk using validated data
    R-->>A: Risk score and model version
    A->>E: Encrypt immutable assessment snapshot
    E-->>A: Ciphertext and wrapped DEK
    A->>DB: Persist encrypted assessment and metadata
    A-->>P: Display estimated risk and report option
```

1. Patient logs in.
2. Patient submits health data, such as age, blood pressure-related indicators, glucose level and smoking history, according to the actual model schema.
3. Server validates input ranges, required fields and data types.
4. Risk calculation runs on the server. Client-provided risk scores must not be trusted.
5. System saves an immutable assessment snapshot with timestamp, model version and computed result; encrypt all sensitive inputs and outputs, including risk score.
6. Patient views results and a clear statement that the calculation is not a medical diagnosis.
7. Patient can request an official application-issued PDF or start a new assessment. Corrections create a new version rather than silently altering an issued report.

## 9. PDF Report Generation and Digital Signature

### 9.1 Issuance Workflow

```mermaid
sequenceDiagram
    actor P as Patient
    participant A as Report Service
    participant DB as Assessment Store
    participant G as PDF Generator
    participant S as Signing Service
    participant K as Issuer Key Store
    participant F as Encrypted File Storage
    P->>A: Request report for assessment ID
    A->>A: Check authentication and ownership
    A->>DB: Retrieve and decrypt authorized snapshot
    A->>G: Generate report with server-derived data
    G-->>A: Unsigned PDF bytes
    A->>S: Sign application-generated PDF
    S->>K: Sign CMS digest with issuer key
    K-->>S: RSA signature
    S-->>A: Signed PDF bytes
    A->>F: Encrypt and store signed PDF
    A->>DB: Save report ID, key ID and issue metadata
    A-->>P: Download signed PDF via HTTPS
```

The generated report includes report ID, assessment ID or non-sensitive reference, assessment time, issuance time, model version, appropriate medical disclaimer, and application issuer identity. The signer is the application, not the patient. A doctor endorsement, if added later, must be a distinct act and signature associated with verified doctor identity.

Do not sign an arbitrary PDF uploaded by a patient using the application issuer key. Uploaded documents are stored as user-supplied documents and are not represented as application-generated reports. The server constructs the official PDF exclusively from an authorized persisted assessment snapshot.

The signed PDF is stored encrypted as an immutable artifact. Subsequent downloads return the same signed bytes; an amended report receives a new report ID/version and signature. Ordinary download does not trigger a new signature. Handle concurrent issuance requests with a transaction/idempotency constraint and clean up orphaned storage objects after failures.

### 9.2 Technical Signature Process

1. Generate PDF from the server-side report data.
2. Add PDF signature field `/Sig` and reserve `/Contents` placeholder before hashing.
3. Set `/ByteRange` to cover all bytes except the reserved signature slot.
4. Compute `h1 = SHA256(PDF_ByteRange)`.
5. Construct CMS signed attributes with `contentType`, `messageDigest = h1`, and optionally `signingTime`.
6. DER encode signed attributes as required by CMS and compute `h2 = SHA256(DER(signedAttributes))`.
7. Sign the attributes with RSA-SHA256 using the issuer private key and PKCS#1 v1.5 encoding. If using a prehashed API, ensure `h2` is not unintentionally hashed again.
8. Package certificate, signer information, attributes and signature into CMS SignedData.
9. Insert CMS into the reserved `/Contents` slot without changing signed byte offsets.
10. Verify the generated artifact before making it available for download.

The existing `pdf_signing/rsa.py`, `cms.py` and `pdf.py` illustrate the primitives and file format. A maintained PDF signing library is preferred for implementation of the revised trusted issuer path.

### 9.3 RSA Mathematical Foundation

```text
n = p × q
phi(n) = (p - 1)(q - 1)
e chosen such that gcd(e, phi(n)) = 1
d = modular_inverse(e, phi(n))
public_key = (n, e)
private_key includes (n, d)
EM = EMSA_PKCS1_v1_5_ENCODE(h2)
s = EM^d mod n
verification: EM' = s^e mod n
accept only if EM' equals the expected encoded digest
```

This is the textbook mathematical explanation; secure libraries may use equivalent key-generation formulas and hardened implementations. A 2048-bit RSA signature value is 256 bytes, while the full CMS container is larger because it includes certificate and attributes.

### 9.4 PDF Verification Workflow

```mermaid
flowchart TD
    A[Signed PDF] --> B[Parse signature and validate ByteRange]
    B --> C{Structure supported?}
    C -->|No| X[Invalid or unsupported]
    C -->|Yes| D[Recalculate document digest]
    D --> E{CMS messageDigest matches?}
    E -->|No| X
    E -->|Yes| F[Verify CMS RSA signature]
    F --> G{Cryptographic signature valid?}
    G -->|No| X
    G -->|Yes| H[Check certificate and trusted issuer registry]
    H --> I{Issuer trusted and policy satisfied?}
    I -->|No| U[Valid signature but untrusted issuer]
    I -->|Yes| T[Valid trusted application report]
```

Verification must distinguish cryptographic validity, document coverage, certificate identity/trust, validity period, and revocation status. Never trust a certificate solely because it is embedded in a PDF. For the prototype, trust a pinned issuer certificate/public key distributed through a trusted channel; for production, use a validated certificate chain and applicable revocation/timestamp policy. `signingTime` alone is not a trusted timestamp.

Possible results:

- `VALID_TRUSTED`: integrity and signature valid, trusted issuer policy satisfied.
- `VALID_UNTRUSTED`: signature valid but signer trust cannot be established.
- `INVALID`: structure/digest/signature failed or forbidden modifications detected.
- `INDETERMINATE`: unsupported format or insufficient trust/status evidence.

Report status (superseded or withdrawn) is a separate business state, not equivalent to cryptographic invalidity. Local/offline verification avoids exposing patient PDFs to a third party. An optional server verifier must limit uploads, avoid persistence and sensitive logging, and clearly disclose that document bytes are sent to the server.

## 10. Consent-Based Medical Data Sharing

### 10.1 Request Access

```mermaid
sequenceDiagram
    actor D as Doctor
    participant A as Consent Service
    actor P as Patient
    participant DB as Database
    D->>A: Request scoped access with purpose and duration
    A->>A: Check verified doctor and valid patient connection
    A->>DB: Store PENDING request
    A-->>P: Notify patient
    P->>A: Review requested records, purpose and expiry
    alt Patient approves
        A->>DB: Create active scoped grant
        A-->>D: Access approved
    else Patient rejects
        A->>DB: Mark request REJECTED
        A-->>D: Request rejected
    end
```

A doctor may request access only after a patient-initiated invitation or authorized consultation connection. Do not expose a searchable global list of patients and health information to arbitrary users.

Request fields include requester, patient, consultation reference, reason, requested resource IDs or explicitly selected category, requested expiry and creation timestamp. Patient sees doctor identity, purpose, exact scope, duration, and whether download is permitted. Approval must not silently grant access to every future record. Patient can optionally initiate a grant directly to a verified doctor using a secure invitation/connection flow.

### 10.2 Read Authorized Data

```mermaid
sequenceDiagram
    actor D as Doctor
    participant A as Backend
    participant C as Authorization Service
    participant E as Encryption Service
    participant F as Encrypted Storage
    D->>A: Open shared report
    A->>C: Validate session, role, grant, scope and expiry
    alt Authorized
        C-->>A: Permit
        A->>F: Retrieve encrypted object
        F-->>A: Ciphertext and metadata
        A->>E: Unwrap DEK and authenticate/decrypt
        E-->>A: Authorized plaintext
        A->>A: Record access audit event
        A-->>D: Display report or authorized download
    else Denied
        A-->>D: Access denied
    end
```

The system checks the current grant on every resource request, including previews, files, download endpoints and API calls. A grant is not a bearer decryption key. It is an authorization record enforced by the trusted backend. Notifications contain only minimal non-sensitive context and never contain plaintext health data or cryptographic secrets.

### 10.3 Revoke and Expire Access

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> REJECTED: Patient rejects
    PENDING --> CANCELLED: Requester or patient cancels
    PENDING --> EXPIRED: Request timeout
    PENDING --> ACTIVE: Patient approves
    ACTIVE --> REVOKED: Patient revokes
    ACTIVE --> EXPIRED: Grant expiry
```

The system denies subsequent access immediately after revocation or expiry, including previously issued application links where feasible. Already downloaded, copied, cached or in-flight data cannot be reliably recalled. Revocation is not remote deletion. Access checks and revocation should be transactional or concurrency-safe. Avoid long-lived storage URLs and use `Cache-Control: no-store` for sensitive responses.

## 11. Optional Hybrid Encryption for Doctor Sharing

Use this extension only if demonstrating asymmetric key distribution is a project requirement. It is separate from PDF signatures and not necessary for baseline server-side consent.

The doctor has a dedicated RSA encryption key pair provisioned automatically at account verification. Its private key is managed in a protected server-side key store under the trusted-server assumption; it is not an issuer signing key and is not placed in the session. The public key is associated with the verified account and has a key ID.

```mermaid
flowchart TD
    A[Patient approves scoped grant] --> B[Create snapshot of approved data]
    B --> C[Generate random sharing DEK]
    C --> D[AES-GCM encrypt bundle]
    C --> E[RSA-OAEP-SHA256 wrap DEK with doctor public key]
    D --> F[(Encrypted shared bundle)]
    E --> F
    G[Doctor requests access] --> H{Grant currently valid?}
    H -->|No| I[Deny]
    H -->|Yes| J[Use recipient key service to unwrap DEK]
    F --> J
    J --> K[Authenticate and decrypt bundle]
    K --> L[Display authorized data]
```

```text
K_share = CSPRNG(32 bytes)
C = AES_GCM_Encrypt(K_share, unique_nonce, scoped_bundle, AAD)
W = RSA_OAEP_SHA256_Encrypt(doctor_public_key, K_share)

# After successful access-control check:
K_share = RSA_OAEP_SHA256_Decrypt(doctor_private_key, W)
bundle = AES_GCM_Decrypt(K_share, nonce, C, AAD)
```

Bind the bundle to grant ID, recipient ID and immutable scope/version via AAD; store wrapped key, recipient key ID, expiry, and encrypted bundle. Do not store raw sharing keys in Flask session cookies. On revocation, disable access and remove dedicated shared artifacts according to retention policy. Preserve audit metadata. A copied bundle and compromised recipient key may remain decryptable; this mechanism does not provide retroactive revocation.

The benefit is demonstrating hybrid encryption with separate recipient keys and avoiding raw key delivery through WhatsApp/email. It does not eliminate trust in the server, and it increases storage and key-management complexity. If true client-side end-to-end encryption is desired, that is a different architecture requiring a recipient-controlled private key, client-side encryption/decryption and revised recovery/security design.

## 12. Proposed Database Schema

| Table | Core fields |
|---|---|
| users | id, username, password_hash, role, account_status, created_at |
| doctor_profiles | user_id, professional_reference, verification_status, verified_by, verified_at |
| assessments | id, patient_id, encrypted_payload, nonce/tag or envelope, wrapped_dek, kek_id, model_version, created_at, version |
| documents | id, patient_id, object_type, safe_display_name, encrypted_storage_ref, envelope metadata, created_at |
| reports | id, assessment_id, patient_id, document_id, issuer_key_id, issued_at, version, business_status, optional artifact digest |
| issuer_keys | key_id, public_certificate, public_fingerprint, status, valid_from, retired_at, revoked_at |
| consultations | id, patient_id, doctor_id, status, created_at |
| access_requests | id, consultation_id, patient_id, doctor_id, purpose, requested_expiry, status, created_at, decided_at |
| access_grants | id, request_id, patient_id, doctor_id, allow_download, starts_at, expires_at, revoked_at |
| grant_resources | grant_id, resource_type, resource_id, resource_version |
| audit_events | id, actor_id, action, resource_type, resource_id, outcome, request_id, occurred_at |
| recipient_keys (optional) | key_id, doctor_id, public_key, private_key_store_ref, status, created_at |
| shared_bundles (optional) | id, grant_id, recipient_key_id, encrypted_storage_ref, wrapped_share_dek, envelope_metadata |

Use foreign keys, unique constraints, indexes, and ownership checks. Ensure grant resources belong to the corresponding patient. Store timestamps in UTC. Do not store plaintext risk scores, health payloads, private PEM, or raw DEKs. Limit sensitive metadata and access to audit logs. Artifact hashes and resource identifiers may also be sensitive and should not be published indiscriminately.

## 13. Proposed API Endpoints

| Method | Endpoint | Authorization / Purpose |
|---|---|---|
| POST | /auth/register | Create patient account; no self-assignment of doctor/admin |
| POST | /auth/login | Authenticate |
| POST | /auth/logout | End session |
| POST | /admin/doctors/{id}/verify | Authorized admin verifies doctor |
| POST | /assessments | Patient creates assessment |
| GET | /assessments | Patient lists own assessments |
| GET | /assessments/{id} | Owner or scoped grant |
| POST | /assessments/{id}/reports | Owner requests official report issuance |
| GET | /reports/{id}/download | Owner or scoped grant with download permission |
| POST | /documents | Patient uploads supplemental document |
| GET | /documents/{id} | Owner or scoped grant |
| POST | /consultations/invitations | Patient initiates doctor connection |
| POST | /access-requests | Verified doctor requests scoped access |
| GET | /access-requests | List requests belonging to current actor |
| POST | /access-requests/{id}/approve | Patient approves owned pending request |
| POST | /access-requests/{id}/reject | Patient rejects owned pending request |
| GET | /access-grants | List grants relevant to current actor |
| POST | /access-grants/{id}/revoke | Patient revokes owned grant |
| GET | /shared/resources | Doctor lists resources under active grants |
| POST | /reports/verify | Optional bounded verification, no persistent PDF upload |
| GET | /issuer/certificates/{key_id} | Publish issuer public certificate |

All state-changing browser requests require CSRF protection; use secure session cookies, input validation, rate limits, request size bounds and consistent authorization. Use 401/403/404 according to authentication and resource disclosure policy; handle invalid state transitions with 409 where appropriate.

The former `/share/keys/generate`, `/share/keys/download`, generic `/share/documents/{id}/sign`, manual `/share/unlock/{id}` and ciphertext delivery UI should be removed from the normal workflow or isolated in an explicitly labeled educational sandbox.

## 14. Recommended Project Structure

```text
finalproject_risikostroke/
├── app.py
├── config.py
├── routes/
│   ├── auth.py
│   ├── assessments.py
│   ├── reports.py
│   ├── documents.py
│   ├── consent.py
│   ├── verification.py
│   └── admin.py
├── services/
│   ├── risk_service.py
│   ├── report_service.py
│   ├── document_service.py
│   ├── authorization_service.py
│   ├── consent_service.py
│   ├── audit_service.py
│   └── key_management_service.py
├── crypto/
│   ├── aead.py
│   ├── key_wrapping.py
│   ├── key_store.py
│   └── recipient_encryption.py  # optional
├── pdf_generator/
├── pdf_signing/
│   ├── signer.py
│   ├── verifier.py
│   └── educational/             # legacy mathematical demonstration
├── models/
├── db/
├── migrations/
├── templates/
├── static/
└── tests/
    ├── test_authorization.py
    ├── test_encryption.py
    ├── test_reports.py
    ├── test_pdf_signature.py
    ├── test_consent.py
    ├── test_key_rotation.py
    └── test_hybrid_sharing.py   # optional
```

The structure is a proposed target, not a requirement to rewrite the entire repository. Reuse stable modules and introduce service boundaries progressively.

## 15. Security Requirements and Threat Model

| Threat | Countermeasure | Residual risk |
|---|---|---|
| Database/storage theft | AES-GCM and wrapped DEKs, separate KEK store | Metadata exposure, compromise of KEK or trusted backend |
| PDF tampering | RSA-SHA256, CMS, full required ByteRange coverage | Verifier must correctly interpret signed PDF and trust issuer |
| Fake report signed by attacker | Trusted issuer certificate/key registry | Issuer key compromise or trust-store compromise |
| Unauthorized medical access / IDOR | Per-resource ownership and active scoped grant checks | Authorization implementation errors |
| Impersonated doctor | Admin verification, role restrictions, secure authentication | Weak manual identity verification |
| Key theft | KMS/HSM or restricted encrypted key storage, rotation | Authorized signing service compromise |
| Replay or stale access | Grant expiry, revocation checks, idempotency, audit | Previously copied data cannot be recalled |
| Malicious uploaded PDF | Strict size/type validation, safe parsing, isolation where feasible | Parser vulnerabilities |
| Sensitive logs | Structured audit metadata, redact payloads and secrets | Operational misconfiguration |
| CSRF/session theft | CSRF protection, secure cookies, TLS, session lifecycle | Compromised browser or endpoint |
| Service outage | Backups, restore tests, monitoring and operational limits | Downtime or unrecoverable key loss |

### CIA Mapping

- Confidentiality: authenticated encryption, secure transport, access control, limited scope and key separation.
- Integrity: AES-GCM authentication for stored objects, RSA-SHA256 signatures for issued reports, immutable snapshots and audit controls.
- Availability: backups of encrypted data and securely managed recoverable keys, disaster recovery and service monitoring. Cryptography alone does not ensure availability.
- Authenticity: authenticated accounts, verified doctor roles and trusted issuer signatures.
- Non-repudiation: limited evidentiary support for application issuance; depends on trustworthy identity, key custody, timestamp and audit evidence. A system signature is not a patient's personal consent signature or a qualified medical signature.

## 16. Implementation Migration Plan

### Phase 1 — Establish security foundations

- Add roles and doctor verification; prevent privilege escalation.
- Introduce centralized authorization service.
- Remove static master-key fallbacks; require explicit secure configuration and fail closed.
- Add AEAD envelope format with algorithm/version and key IDs.
- Add database migrations and backups; verify legacy decryption before switching writes.
- Preserve original data until migrated ciphertext is authenticated and validated. Rotate exposed/default keys where applicable.

### Phase 2 — Official PDF issuance

- Provision application issuer signing key and trust registry.
- Reuse PDF generator, but generate only from persisted server-side assessment results.
- Replace patient PEM upload with internal issuer signing service.
- Persist immutable signed artifacts and report metadata.
- Add trust-aware verification and interoperability tests.

### Phase 3 — Consent and sharing

- Add consultation connection, scoped requests, approval/rejection and expiry/revocation.
- Enforce authorization at every endpoint that serves medical data.
- Replace manual ciphertext delivery and unlock UI with authorized dashboard.
- Add audit events and privacy-preserving notifications.

### Phase 4 — Optional hybrid encryption

- Implement separate doctor recipient keys if required by the academic rubric.
- Implement AES-GCM sharing bundles and explicit RSA-OAEP-SHA256 key wrapping.
- Add bundle lifecycle management and key rotation tests.

### Phase 5 — Hardening and validation

- Verify external PDF interoperability and negative security scenarios.
- Conduct permission, malformed-input and concurrency tests.
- Add retention, backup/restore and security configuration documentation.
- Review production clinical, privacy and legal requirements before real patient deployment.

Legacy private-key-signed reports must remain distinguishable from new application-issued reports. Do not silently relabel old signatures as trusted issuer signatures. Preserve historical public keys where available. Existing blanket sharing approvals should be revoked or re-consented under the new scoped policy rather than automatically broadened.

## 17. Testing and Acceptance Criteria

| ID | Scenario | Expected outcome |
|---|---|---|
| T01 | Patient creates assessment | Validated result encrypted and persisted |
| T02 | Inspect database/file storage | No plaintext health payload or raw DEK |
| T03 | Modify ciphertext/tag/AAD | AES-GCM rejects decryption |
| T04 | Patient issues official report | Signed report generated from owned snapshot |
| T05 | Submit arbitrary PDF to issuer signing path | Rejected; no application endorsement |
| T06 | Download same report twice | Same immutable signed bytes |
| T07 | Verify original signed PDF | Cryptographically valid and trusted when policy satisfied |
| T08 | Modify signed PDF content or append disallowed data | Invalid or rejected under coverage policy |
| T09 | PDF signed with unrelated self-signed certificate | Not labeled trusted application report |
| T10 | Rotate issuer signing key | New reports use new key; old trusted public keys retained |
| T11 | Unverified doctor requests data | Denied |
| T12 | Verified doctor requests access without patient connection | Denied |
| T13 | Doctor reads pending/rejected request resources | Denied |
| T14 | Patient approves selected report | Doctor can access only approved scope |
| T15 | Doctor accesses another patient's resource by guessed ID | Denied |
| T16 | Grant revoked or expired | Subsequent resource requests denied |
| T17 | Doctor tries unauthorized download | Denied |
| T18 | Patient attempts to assign own doctor/admin role | Denied |
| T19 | CSRF or invalid session | State-changing operation denied |
| T20 | Optional RSA wrapping with wrong recipient key | Decryption rejected |
| T21 | Malformed or oversized PDF upload | Controlled rejection |
| T22 | Missing master/issuer key configuration | Fail closed; no insecure fallback |
| T23 | Concurrent report issuance | No conflicting artifacts or incorrect report association |
| T24 | Backup and restore including key recovery | Authorized historical data remains available |
| T25 | External PDF verifier (e.g. pdfsig) | Signature interoperability confirmed; trust evaluated separately |

Tests above define proposed acceptance criteria. They have not been executed against the revised architecture.

## 18. Old vs New Workflow

| Aspect | Existing design | Revised design |
|---|---|---|
| Key generation | Manual user action | Deployment-managed issuer key; optional automatically provisioned recipient keys |
| PDF signer | Patient/owner of uploaded document | Application issuing its own assessment report |
| Private key handling | Download and upload PEM | Restricted key service; no PEM in user workflow |
| Medical sharing | Generic user-to-user access request | Verified doctor and patient consultation connection |
| Scope | Broad sharing snapshot | Explicit resources, purpose, expiry and download policy |
| Key delivery | Manual ciphertext over WA/email | Internal authorization; optional automatic RSA wrapping |
| Verification | Mathematical validity and current account fingerprint | Signature validity, coverage, trusted issuer and lifecycle policy |
| Revocation | Access status and shared artifact removal | Per-request grant enforcement; explicit limits on downloaded copies |
| Data integrity | Existing encryption/signature implementation | Authenticated encryption plus trusted report signature |
| User experience | Crypto-oriented | Healthcare-oriented |

## 19. Presentation Defense — Why and How

**Why change the workflow?**
The previous workflow was useful for demonstrating cryptography, but it required patients to manage cryptographic keys and manually distribute ciphertext. The new workflow preserves security principles while matching real healthcare tasks and reducing key-handling errors.

**Why should the application sign the PDF instead of the patient?**
The application is the issuer of the calculated result. Its signature proves the report was issued using its trusted key and has not been altered within the supported signature policy. Patient consent is a separate action.

**Why keep RSA if AES already protects data?**
AES protects stored data confidentiality and, with GCM, integrity. RSA signatures allow public verification of the application's issued reports without sharing a secret. Optional RSA-OAEP supports recipient-specific key wrapping.

**Why not encrypt the whole PDF with RSA?**
RSA has strict message-size constraints and is inefficient for large payloads. AES encrypts large documents efficiently; RSA is used for signatures or wrapping small keys.

**How does the doctor gain access without a private key upload?**
The backend verifies the doctor's identity and scoped consent grant, then decrypts the permitted object through key management. In optional hybrid mode, the key service unwraps a sharing key with a separate recipient private key.

**Why use consent instead of role alone?**
A verified doctor must not automatically access every patient. Consent grants limit access to a particular patient, resource, purpose, and time window.

**Can a valid PDF signature prove that a patient has stroke?**
No. It authenticates application issuance and integrity, not medical correctness or a clinical diagnosis.

**How does revocation work?**
The system marks a grant revoked and denies later requests. It cannot guarantee deletion of copies that were previously downloaded.

**Is this end-to-end encrypted?**
No. In this design the trusted backend can decrypt authorized records. True end-to-end encryption requires a different client-side key custody and recovery model.

**Why is a self-signed certificate insufficient by itself?**
Anyone can create one. The verifier must independently trust the issuer's public key/certificate or validate an appropriate certificate chain.

## 20. Definition of Done

The revised prototype is complete when a patient can create an assessment, download an automatically signed report, and share selected records with a verified doctor through explicit consent, without handling PEM or ciphertext manually. The doctor can access only approved resources while the grant is active. Modified reports and unauthorized access attempts are rejected; valid signatures from unknown issuers are not mistaken for trusted application reports. Data at rest is authenticated-encrypted, keys are separated and protected, audit events are recorded, and all relevant acceptance tests pass.

The optional hybrid sharing extension is complete only if required and independently tested. The system remains an academic prototype until production-grade security, privacy, regulatory and clinical requirements are separately satisfied.
