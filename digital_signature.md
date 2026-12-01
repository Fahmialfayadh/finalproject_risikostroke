# Dokumentasi & Justifikasi Desain: Tanda Tangan Digital PDF (`crypto/signature/`)

Dokumen ini mendokumentasikan arsitektur, alur kerja, pemisahan batas pustaka (*library*), serta **justifikasi setiap keputusan desain** untuk fitur **Penandatanganan Digital dan Verifikasi PDF Tersemat (*Embedded PDF Digital Signature*)** pada aplikasi web **Stroke Risk Calculator**, sebagai kelanjutan langsung dari [`documentation.md`](documentation.md) dan [`assymetric.md`](assymetric.md).

---

## 1. Kesinambungan Skenario Aplikasi

Fitur ini tetap berjalan di dalam skenario yang sama dengan tugas sebelumnya:
1. Pengguna (pasien atau tenaga klinis) menghitung risiko stroke, mengunduh atau menyimpan laporan risiko stroke berformat PDF, serta mengunggah berkas medis privat (seperti hasil lab, surat rujukan, atau laporan PDF) pada **Dokumen & Gambar Privat** (`/share/documents`).
2. Setiap dokumen yang disimpan di server tetap dienkripsi *at-rest* dengan **AES-CBC** dan kunci per dokumen dibungkus (*key wrapping*) oleh Master Key.
3. Dengan fitur baru ini, pemilik dokumen PDF dapat **menandatangani PDF secara digital menggunakan kunci privat RSA-2048 miliknya** (baik langsung saat mengunggah, maupun terhadap PDF yang sudah tersimpan / laporan hasil kalkulasi). Jika pengguna belum memiliki pasangan kunci RSA, aplikasi dapat langsung **membangkitkannya**.
4. Tanda tangan disematkan (**embedded**) di dalam berkas PDF itu sendiri mengikuti standar **ISO 32000-1 (`/SubFilter /adbe.pkcs7.detached`)**, sehingga ketika berkas PDF diunduh atau dibagikan melalui mekanisme *encrypted data sharing* (`/share/unlock/<req_id>`), penerima maupun pihak ketiga dapat memverifikasi keaslian dan integritas PDF tersebut—baik melalui **aplikasi web ini** maupun melalui **pembaca PDF pihak ketiga** (seperti Poppler `pdfsig`, Adobe Acrobat Reader, Okular, dan LibreOffice).

---

## 2. Batasan Penggunaan Library vs Logika Kustom

Sesuai persyaratan teknis (*library* hanya digunakan untuk membangkitkan pasangan kunci, menghitung hash, enkripsi/dekripsi, serta membaca/menulis struktur PDF; **seluruh logika penandatanganan dan verifikasi dibuat sendiri**):

| Komponen | Sumber | Batas Penggunaan |
| :--- | :--- | :--- |
| Pembangkitan & parsing kunci RSA PEM | `pycryptodome` (`Crypto.PublicKey.RSA`) | Hanya untuk `RSA.generate(2048)` dan `RSA.import_key()` guna mengekstrak parameter bilangan bulat `(n, e, d)`. **Tidak** memakai `Crypto.Signature.pkcs1_15` / `pss`. |
| Perhitungan nilai hash | `hashlib` (stdlib Python) | Hanya untuk menghitung digest `SHA-256` (serta `SHA-1` khusus `SubjectKeyIdentifier` X.509 dan dukungan verifikasi `SHA-384`/`SHA-512`). |
| Enkripsi/dekripsi dokumen *at-rest* & *key sharing* | `crypto/` (AES-CBC & RSA-OAEP tugas sebelumnya) | Tetap digunakan untuk melindungi file di `instance/uploads/` dan distribusi `K_share`. |
| Membaca struktur PDF & serialisasi kamus PDF | `pypdf` (`PdfReader`, `DictionaryObject`, `ArrayObject`) | Hanya untuk membaca struktur dokumen PDF unggahan (Catalog `/Root`, halaman, `/AcroForm`, `/Annots`, `/Size`, `xref`) dan menserialisasikan kamus yang diperbarui. `pypdf` tidak memiliki fungsi sign/verify. |
| **ASN.1 DER Encoder & Decoder** | **Buatan sendiri** (`crypto/signature/asn1.py`) | Enkode/dekode TLV DER lengkap (INTEGER, BIT STRING, OCTET STRING, OID, UTCTime, SEQUENCE, SET terurut kanonis, tag eksplisit/implisit). |
| **RSASSA-PKCS1-v1_5 Sign & Verify** | **Buatan sendiri** (`crypto/signature/rsa_sign.py`) | Implementasi RFC 8017 §8.2 & §9.2: padding `EMSA-PKCS1-v1_5` (`0x00 0x01 0xFF.. 0x00 || DigestInfo`), penandatanganan `pow(m, d, n)`, dan verifikasi `pow(s, e, n)` dengan perbandingan waktu konstan (`hmac.compare_digest`). |
| **Sertifikat X.509 v3 & CMS/PKCS#7 SignedData** | **Buatan sendiri** (`crypto/signature/cms.py`) | Pembentukan & parsing sertifikat X.509 v3 *self-signed* (RFC 5280) serta struktur `ContentInfo` / `SignedData` (`adbe.pkcs7.detached`, RFC 5652). |
| **PDF Incremental Update Embedder & Verifier** | **Buatan sendiri** (`crypto/signature/pdf_signature.py`) | Penyematan kamus `/Type /Sig`, widget `/FT /Sig`, stempel visual Form XObject, `/ByteRange` *in-place patching*, dukungan ganda `xref` tabel & `/Type /XRef` stream, serta ekstraksi dan deteksi manipulasi (*tampering*). |

---

## 3. Struktur Modul & Arsitektur

```text
crypto/signature/
├── __init__.py          # Ekspor publik API penandatanganan & verifikasi PDF
├── asn1.py              # ASN.1 DER encoder & decoder kustom (RFC 5280 / RFC 5652)
├── rsa_sign.py          # RSASSA-PKCS1-v1_5 (EMSA padding, pow(m,d,n), pow(s,e,n))
├── cms.py               # Builder & verifier X.509 v3 self-signed + CMS/PKCS#7 detached
└── pdf_signature.py     # Embedder Incremental Update PDF + verifier integritas & kunci
```

### Diagram Alur Penandatanganan & Verifikasi PDF

```mermaid
flowchart TD
    subgraph S["Alur Penandatanganan PDF (sign_pdf_bytes)"]
        S1["Pemilik Unggah/Pilih PDF + Private Key (.pem)"] --> S2{"Akun punya RSA key?"}
        S2 -- "Belum" --> S3["Bangkitkan RSA-2048 -> simpan public_key ke DB, unduh .pem"]
        S3 --> S4["Validasi kecocokan (n,e) private key vs users.public_key"]
        S2 -- "Sudah" --> S4
        S4 --> S5["Baca struktur PDF via pypdf (Catalog, Page 1, XRef type)"]
        S5 --> S6["Tambahkan Incremental Update: AcroForm /FT /Sig + /Type /Sig + Placeholder /ByteRange & /Contents"]
        S6 --> S7["Hitung offset tepat & patch /ByteRange [0 b1 b2 b3]"]
        S7 --> S8["Hitung H = SHA-256(pdf[0:b1] || pdf[b2:b2+b3])"]
        S8 --> S9["Bangun X.509 v3 self-signed + CMS/PKCS#7 signedAttrs (DER)"]
        S9 --> S10["Tanda tangani DER SET(signedAttrs): s = m^d mod n (EMSA-PKCS1-v1_5)"]
        S10 --> S11["Sisipkan hex PKCS#7 ke /Contents <...> -> Enkripsi AES & Simpan"]
    end

    subgraph V["Alur Verifikasi PDF (verify_pdf_signatures)"]
        V1["Baca PDF & Ekstrak Field /FT /Sig (/ByteRange, /Contents)"] --> V2["Validasi /ByteRange: b0=0, celah tepat <HEX>, cek byte tambahan pasca-TTD"]
        V2 --> V3["Dekode ASN.1 DER PKCS#7 dari celah /Contents (pastikan padding 0x00)"]
        V3 --> V4["Hitung H_calc = SHA-256(ByteRange) & bandingkan dengan messageDigest"]
        V4 --> V5["Re-tag signedAttrs (0xA0 -> 0x31) & verifikasi s^e mod n == EMSA(signedAttrs)"]
        V5 --> V6["Cocokkan (n, e) sertifikat X.509 terhadap users.public_key di DB / pembanding"]
        V6 --> V7["Tampilkan Laporan Audit Kriptografi Lengkap"]
    end
```

---

## 4. Justifikasi Setiap Keputusan Desain

### D1. Algoritma Tanda Tangan: RSASSA-PKCS1-v1_5 (RSA-2048)
- **Keputusan:** Menggunakan **RSASSA-PKCS1-v1_5** (RFC 8017 §8.2) dengan kunci **RSA-2048**.
- **Alternatif yang dipertimbangkan:** RSA-PSS, ECDSA (P-256), atau Ed25519.
- **Justifikasi:**
  1. **Kesinambungan kunci:** Tugas sebelumnya telah membangun infrastruktur kunci asimetris **RSA-2048** (`users.public_key` dan `<username>_private.pem`). Menggunakan RSASSA-PKCS1-v1_5 memungkinkan pemilik menggunakan pasangan kunci yang sama tanpa memecah manajemen kunci pengguna.
  2. **Kompatibilitas pembaca PDF pihak ketiga:** RSASSA-PKCS1-v1_5 didukung secara universal oleh seluruh pembaca PDF (Poppler `pdfsig`, Adobe Acrobat Reader, Foxit, Okular, LibreOffice, macOS Preview), sedangkan Ed25519 dan sebagian varian RSA-PSS belum didukung merata pada pembaca PDF lama.
  3. **Keamanan & performa:** RSA-2048 memberikan kekuatan keamanan ~112-bit (sesuai rekomendasi NIST SP 800-57), waktu tanda tangan ~2–3 ms, dan verifikasi <0,1 ms. Skema padding deterministik `EMSA-PKCS1-v1_5` (`0x00 || 0x01 || 0xFF...0xFF || 0x00 || DigestInfo`) melindungi dari serangan *textbook RSA* (*existential forgery*) dan diverifikasi menggunakan perbandingan *constant-time* (`hmac.compare_digest`).

### D2. Fungsi Hash Kriptografi: SHA-256
- **Keputusan:** Menggunakan **SHA-256** (`OID 2.16.840.1.101.3.4.2.1`) untuk hashing dokumen PDF, atribut CMS, dan penandatanganan sertifikat X.509.
- **Alternatif yang dipertimbangkan:** MD5, SHA-1, SHA-512.
- **Justifikasi:**
  1. MD5 dan SHA-1 telah rusak terhadap serangan kolisi (*SHAttered*) dan ditolak oleh pembaca PDF modern.
  2. SHA-256 memberikan resistansi kolisi 128-bit, didukung universal pada ISO 32000-1 dan RFC 5652, serta menghasilkan `DigestInfo` 51 byte yang pas untuk RSA-2048 (blok 256 byte). Verifier juga mendukung pembacaan digest SHA-384/SHA-512 untuk fleksibilitas memverifikasi PDF eksternal.

### D3. Standar Penyematan: ISO 32000-1 `/SubFilter /adbe.pkcs7.detached` (CMS/PKCS#7)
- **Keputusan:** Menyematkan tanda tangan ke dalam PDF melalui kamus `/Type /Sig` dengan `/Filter /Adobe.PPKLite` dan `/SubFilter /adbe.pkcs7.detached` berisi struktur **CMS/PKCS#7 `SignedData`** (RFC 5652) yang dibangun dari nol menggunakan encoder ASN.1 DER kustom.
- **Alternatif yang dipertimbangkan:** Menyimpan tanda tangan mentah pada field metadata kustom PDF (`/Info` atau komentar `%SIG:`) atau file terpisah (`.sig`).
- **Justifikasi:**
  1. Tanda tangan terpisah melanggar syarat *"disematkan (embedded) di dalam PDF"*.
  2. Field metadata kustom tidak dikenali oleh pembaca PDF pihak ketiga dan tidak memiliki mekanisme standar `/ByteRange` untuk mengecualikan blok tanda tangan dari cakupan hash.
  3. `/adbe.pkcs7.detached` adalah standar industri PDF yang diakui oleh seluruh pembaca PDF pihak ketiga. Penyertaan `signedAttrs` (`contentType`, `signingTime`, `messageDigest`) dengan pengurutan DER kanonis dan konversi tag `[0] IMPLICIT (0xA0)` menjadi `SET (0x31)` saat hashing menjamin kesesuaian penuh dengan RFC 5652 §5.4.

### D4. Sertifikat X.509 v3 Self-Signed Tersemat dalam PKCS#7
- **Keputusan:** Membangkitkan sertifikat **X.509 v3 *self-signed*** (RFC 5280) secara kustom dengan `CN=<username>`, `O=Stroke Risk Calculator`, `OU=Digital Signature`, ekstensi `BasicConstraints (CA:FALSE)`, `KeyUsage (digitalSignature, contentCommitment)`, dan `SubjectKeyIdentifier`, lalu menyematkannya di `SignedData.certificates`.
- **Alternatif yang dipertimbangkan:** Mengandalkan Otoritas Sertifikat (CA) eksternal komersial atau tidak menyertakan sertifikat.
- **Justifikasi:**
  1. Struktur `adbe.pkcs7.detached` mewajibkan sertifikat X.509 agar pembaca PDF pihak ketiga dapat mengekstrak kunci publik penandatangan dan memvalidasi integritas kriptografi dokumen secara mandiri (*offline*).
  2. Tanpa infrastruktur CA komersial, sertifikat *self-signed* yang dibangun dari kunci RSA pengguna adalah solusi paling tepat: pembaca pihak ketiga memvalidasi bahwa tanda tangan kriptografis utuh (`Signature Validation: Signature is Valid`), dan pengguna disediakan tombol opsional untuk mengunduh file `.crt` jika ingin menambahkannya ke *trust store* lokal.
  3. Di dalam aplikasi web ini, kepercayaan identitas diperkuat dengan mencocokkan langsung komponen kunci publik `(n, e)` dari sertifikat tersemat terhadap `users.public_key` di database.

### D5. Modifikasi PDF via *Incremental Update* (Dukungan Ganda XRef Tabel & XRef Stream)
- **Keputusan:** Menambahkan tanda tangan melalui **PDF Incremental Update** (menambahkan objek terbarui/baru di belakang `%%EOF` asli) dengan deteksi otomatis jenis XRef asal (tabel `xref` tradisional pada PDF 1.4 vs `/Type /XRef` stream pada PDF 1.5+).
- **Alternatif yang dipertimbangkan:** Menulis ulang seluruh dokumen PDF dari awal (*full rewrite*).
- **Justifikasi:**
  1. *Incremental Update* tidak mengubah satu byte pun dari dokumen asli, sehingga tata letak, font, gambar, dan **tanda tangan digital sebelumnya tetap utuh** (mendukung *multi-signature* secara alami).
  2. Sesuai ISO 32000-1 §7.5.8.4, PDF yang menggunakan `/Type /XRef` stream (umum dari Chrome, Word, LibreOffice) harus menerima *incremental update* bertipe `/Type /XRef` stream pula agar tidak ditolak pembaca PDF pihak ketiga; sebaliknya PDF 1.4 (seperti keluaran `reportlab`) menerima tabel `xref` tradisional.
  3. Reservasi *placeholder* berukuran tetap untuk `/ByteRange` (36 byte) dan `/Contents` (8.192 byte / 16.384 karakter hex) memungkinkan *in-place patching* tanpa menggeser offset objek maupun tabel XRef.

### D6. Kebijakan *Zero Server-Side Private Key* & Pembangkitan Kunci Otomatis
- **Keputusan:** Private key `.pem` **tidak pernah disimpan di database**. Pemilik memasukkan `.pem` saat menandatangani, atau memakai `session["pending_pem"]` sesaat setelah pembangkitan kunci sebelum diunduh. Sebelum penandatanganan dieksekusi, sistem memverifikasi kecocokan `(n, e)` antara private key yang diberikan dengan `users.public_key` pemilik akun.
- **Justifikasi:**
  1. Mempertahankan model keamanan *non-repudiation* dan konsistensi dengan Tugas 2: server maupun administrator database tidak dapat memalsukan tanda tangan atas nama pengguna.
  2. Pengecekan `public_key_matches_private_key()` mencegah pengguna menandatangani dokumen atas nama akunnya memakai kunci privat acak yang tidak terdaftar pada akunnya.
  3. Jika pengguna belum memiliki pasangan kunci RSA, tombol pembangkitan langsung (dan opsi bangkitkan otomatis saat unggah PDF) menghilangkan hambatan UX sembari tetap menyerahkan berkas `<username>_private.pem` sekali unduh kepada pemilik.

### D7. Penguatan Logika Verifikasi terhadap Serangan Manipulasi PDF
- **Keputusan:** Verifier kustom tidak hanya memeriksa RSA + hash, melainkan melakukan 5 lapis validasi:
  1. **Validasi ketat `/ByteRange`:** Memastikan `b0 == 0`, celah `[b1, b2]` persis diawali `<` dan diakhiri `>`, serta membaca byte CMS **langsung dari celah `pdf_bytes[b1+1:b2-1]`** (bukan dari kamus objek duplikat).
  2. **Deteksi *trailing byte injection* / modifikasi pasca-TTD:** Untuk tanda tangan terakhir, `b2 + b3` harus tepat sama dengan `len(pdf_bytes)`. Penambahan bahkan 1 byte komentar setelah `%%EOF` akan langsung ditandai gagal.
  3. **Validasi panjang pasti ASN.1 DER:** Menggunakan `exact_der_len` dari `der_decode()` dan memastikan seluruh byte sisa pada `/Contents` benar-benar `0x00` (menghindari `.rstrip(b"\x00")` yang dapat merusak payload DER sah atau meloloskan byte sisipan).
  4. **Validasi `messageDigest` + `RSASSA-PKCS1-v1_5`:** Mencocokkan digest SHA-256 byte dokumen terhadap atribut `messageDigest` pada `signedAttrs`, lalu memverifikasi `pow(s, e, n)` terhadap `EMSA-PKCS1-v1_5(DER_SET(signedAttrs))`.
  5. **Pencocokan kunci publik terdaftar & opsional pembanding:** Mencocokkan `(n, e)` sertifikat ke seluruh `users.public_key` di database serta kunci pembanding eksplisit (misalnya kunci milik pemilik data saat penerima memverifikasi PDF bersama).

### D8. Stempel Visual Opsional Menggunakan Font Base-14
- **Keputusan:** Menyediakan stempel visual tanda tangan opsional (aktif secara default) di sudut kanan bawah halaman pertama PDF menggunakan Form XObject dan font standar PDF Base-14 (`/Helvetica` & `/Helvetica-Bold`).
- **Justifikasi:** Memberikan indikator visual langsung saat PDF dibuka di pembaca PDF manapun tanpa menambah ukuran berkas karena font eksternal tidak perlu disematkan, sementara pengguna tetap dapat memilih mode tanda tangan tak kasat mata (`/Rect [0 0 0 0]`) bila tata letak dokumen tidak boleh tersentuh.

---

## 5. Integrasi Basis Data & Endpoint Flask

### A. Pembaruan Tabel `private_documents` (`models/share.py` & `app.py`)
Kolom metadata ringan ditambahkan (dengan migrasi otomatis *idempotent* di `ensure_schema()`):
- `is_signed` (`Boolean`, default `False`): Status penandatanganan untuk tampilan cepat pada daftar dokumen.
- `signed_at` (`DateTime`, nullable): Waktu penandatanganan terakhir.
- `signature_reason` (`String(255)`, nullable): Ringkasan alasan penandatanganan.

*(Catatan: Status kebenaran kriptografis saat verifikasi selalu dihitung ulang langsung dari berkas PDF tersemat, tidak pernah sekadar mempercayai kolom database.)*

### B. Daftar Endpoint Baru & Diperbarui (`routes/share.py`)

| Endpoint | Metode | Kegunaan |
| :--- | :--- | :--- |
| `/share/documents/upload` | `POST` | Mendukung opsi **tanda tangani PDF langsung saat unggah** (termasuk pembangkitan RSA-2048 otomatis jika belum memiliki kunci) sekaligus mendeteksi PDF yang sudah tertandatangani. |
| `/share/documents/save_report` | `POST` | Menyimpan laporan PDF hasil kalkulasi risiko stroke langsung ke Dokumen Privat dan mengarahkan ke halaman penandatanganan. |
| `/share/documents/<doc_id>/sign` | `GET`, `POST` | Halaman penandatanganan PDF privat milik pengguna menggunakan Private Key `.pem` (dilengkapi tombol pembangkitan kunci RSA bila belum aktif). |
| `/share/documents/<doc_id>/verify` | `GET` | Verifikasi satu klik terhadap PDF milik sendiri dengan laporan audit kriptografi lengkap. |
| `/share/verify` | `GET`, `POST` | Verifier mandiri untuk mengunggah sembarang berkas PDF (terbuka juga bagi verifikator eksternal) dan mencocokkannya dengan seluruh akun terdaftar atau public key `.pem` pembanding. |
| `/share/file/<req_id>/<idx>/verify` | `GET` | Verifikasi satu klik bagi penerima data bersama untuk memastikan PDF yang dibagikan benar-benar ditandatangani oleh pemilik data (`req.owner.public_key`) dan belum dimodifikasi. |
| `/share/keys/certificate` | `GET` | Mengunduh sertifikat X.509 v3 *self-signed* (`.crt`) dari pasangan kunci yang baru dibangkitkan untuk impor opsional ke *trust store* pembaca PDF pihak ketiga. |

---

## 6. Verifikasi Pembaca PDF Pihak Ketiga (`pdfsig` & `openssl`)

Berkas PDF yang ditandatangani oleh modul kustom ini (baik PDF 1.4 keluaran `reportlab` dengan tabel `xref` tradisional, PDF 1.5+ dengan `/Type /XRef` stream, maupun PDF bertanda tangan ganda) telah diuji langsung menggunakan utilitas standar **Poppler `pdfsig 24.02.0`** dan **OpenSSL 3.0.13**:

```text
$ pdfsig -nocert signed_reportlab.pdf
Digital Signature Info of: signed_reportlab.pdf
Signature #1:
  - Signature Field Name: StrokeRiskSig_20261201042553
  - Signer Certificate Common Name: dr_budi
  - Signer full Distinguished Name: CN=dr_budi,OU=Digital Signature,O=Stroke Risk Calculator
  - Signing Time: Dec 01 2026 11:25:53
  - Signing Hash Algorithm: SHA-256
  - Signature Type: adbe.pkcs7.detached
  - Signed Ranges: [0 - 5468], [21854 - 22187]
  - Total document signed
  - Signature Validation: Signature is Valid.
```

Hasil pengujian memastikan bahwa tanda tangan digital tersemat dapat diverifikasi secara independen baik oleh **verifier kustom aplikasi** maupun oleh **pembaca PDF pihak ketiga**.
