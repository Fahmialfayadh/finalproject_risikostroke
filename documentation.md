# Implemented workflow (v2)

The implementation follows the baseline of [architecture_v2.md](docs/architecture_v2.md). Use [README.md](README.md) for conda `collage` setup, operating procedures, migration and recovery.

| Boundary | Modules | Responsibility |
|---|---|---|
| HTTP | `routes/auth.py`, `assessments.py`, `reports.py`, `documents.py`, `consent.py`, `admin.py` | Validation, sessions, CSRF integration and presentation |
| Risk | `services/risk_service.py`, `stroke_model.py` | Preserve existing logistic WOE model; encrypt immutable input/result snapshots |
| Access | `services/authorization_service.py`, `consent_service.py` | Patient ownership or current verified doctor grant, exact resource/version, expiry and download policy |
| Documents | `services/document_service.py` | Bounded supplemental PDFs and encrypted immutable objects |
| Issuance | `services/report_service.py`, `pdf_signing/signer.py` | Construct report exclusively from stored assessment; sign using restricted issuer key; verify and persist once |
| Verification | `pdf_signing/verifier.py` | pyHanko integrity checks, entire-file coverage, pinned certificate and issuer lifecycle policy |
| Crypto/keys | `crypto/aead.py`, `services/key_management_service.py`, `manage.py` | AES-GCM, AES-KW, independent external key store, provisioning and rotation |
| Persistence | `models/healthcare.py`, `models/user.py`, `migrations/` | Versioned v2 tables, foreign keys, idempotency and read-only legacy import |
| Audit | `services/audit_service.py` | Actor/action/resource/outcome/request ID/time; no health payloads or secrets |

Public registration creates patients only. Deployment operators create doctors/admins using the CLI. Admin verifies doctors; patients invite them and decide requests. All medical reads use owner/scoped authorization. Admin has no blanket health access. Report generation/signing is available only to the assessment owner; uploaded documents cannot enter that issuer path.

The v2 database and encrypted object directory are separate from legacy state. No destructive in-place migration runs on startup. Old RSA/CMS arithmetic is isolated under `pdf_signing/educational/` and never imported by v2 services. `assymetric.md` is historical educational material, not current operational guidance.

Optional recipient RSA-OAEP sharing bundles are not implemented; baseline server-enforced consent needs no patient or doctor private keys. The prototype does not include external professional verification, clinical validation, trusted timestamps, production certificate chain/revocation infrastructure, E2EE, or guaranteed recall of previously received data.
