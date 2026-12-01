"""Regression coverage for the application issuer route replacing manual PEM signing."""
import io
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

from pypdf import PdfReader
from db.base import db
from models import Report, Document
from tests.helpers import assessment, post, as_user, sample_pdf


def test_issued_report_is_trusted_immutable_and_persisted(app, client, accounts):
    as_user(client, accounts["patient"])
    item = assessment(client)
    url = f"/assessments/{item['id']}/reports"
    issued = post(client, url, {}).get_json()
    first = client.get(issued['download_url'])
    assert first.status_code == 200
    second = post(client, url, {}).get_json()
    assert second['id'] == issued['id']
    assert first.data == client.get(second['download_url']).data
    result = post(client, '/reports/verify', data={'signed_pdf': (io.BytesIO(first.data), 'report.pdf')}).get_json()
    assert result['status'] == 'VALID_TRUSTED'
    assert result['timestamp_trusted'] is False
    text = ''.join(page.extract_text() for page in PdfReader(io.BytesIO(first.data)).pages)
    assert item['id'] in text and issued['id'] in text and 'logistic-woe-v1' in text
    with app.app_context():
        assert db.session.query(Report).count() == 1
        document = db.session.query(Document).one()
        path = app.config['ENCRYPTED_STORAGE_DIR'] / document.encrypted_storage_ref
        assert b'%PDF' not in path.read_bytes()
        assert b'PRIVATE KEY' not in document.envelope.encode()
    pdfsig = shutil.which('pdfsig')
    if pdfsig:
        path = app.config['ENCRYPTED_STORAGE_DIR'] / 'external-check.pdf'
        path.write_bytes(first.data)
        result = subprocess.run([pdfsig, str(path)], capture_output=True, text=True)
        assert 'Signature is Valid' in result.stdout + result.stderr


def test_report_rejects_client_payload_and_uploaded_pdf(client, accounts):
    as_user(client, accounts['patient'])
    item = assessment(client)
    url = f"/assessments/{item['id']}/reports"
    assert post(client, url, {'prob': 0.01}).status_code == 400
    assert post(client, url, data={'pdf': (io.BytesIO(sample_pdf()), 'fake.pdf')}).status_code == 400
    for path in ['/share/keys/generate', '/share/keys/download', '/share/documents/1/sign', '/share/unlock/1', '/download_pdf']:
        assert post(client, path, {}).status_code in (404, 405)


def test_report_owner_check_and_admin_cannot_issue(client, accounts):
    as_user(client, accounts['patient'])
    item = assessment(client)
    as_user(client, accounts['other'])
    assert post(client, f"/assessments/{item['id']}/reports", {}).status_code == 404
    as_user(client, accounts['admin'])
    assert post(client, f"/assessments/{item['id']}/reports", {}).status_code == 403


def test_concurrent_issuance_returns_single_artifact(app, client, accounts):
    as_user(client, accounts['patient'])
    item = assessment(client)
    def issue(_):
        local_client = app.test_client()
        as_user(local_client, accounts['patient'])
        response = post(local_client, f"/assessments/{item['id']}/reports", {})
        assert response.status_code == 201, response.data
        return response.get_json()['id']
    with ThreadPoolExecutor(max_workers=2) as executor:
        ids = list(executor.map(issue, range(2)))
    assert len(set(ids)) == 1
    with app.app_context():
        assert db.session.query(Report).count() == 1
        assert db.session.query(Document).count() == 1
        assert len(list(app.config['ENCRYPTED_STORAGE_DIR'].glob('*.enc'))) == 1
