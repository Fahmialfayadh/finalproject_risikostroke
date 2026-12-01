import shutil
import sqlite3
from app import create_app
from db.base import db
from tests.helpers import as_user, assessment, post


def test_backup_and_restore_database_objects_and_keys(app, client, accounts, tmp_path):
    as_user(client, accounts["patient"])
    item = assessment(client)
    report = post(client, f"/assessments/{item['id']}/reports", {}).get_json()
    original = client.get(report["download_url"]).data
    recovered = tmp_path / "recovered"
    recovered.mkdir()
    keys = app.extensions["key_store"]
    shutil.copytree(keys.directory, recovered / "keys")
    shutil.copytree(app.config["ENCRYPTED_STORAGE_DIR"], recovered / "objects")
    with app.app_context():
        database_path = db.engine.url.database
    with sqlite3.connect(database_path) as source, sqlite3.connect(recovered / "stroke.sqlite") as destination:
        source.backup(destination)
    config = dict(app.config, SQLALCHEMY_DATABASE_URI=f"sqlite:///{recovered / 'stroke.sqlite'}",
                  KEY_STORE_DIR=str(recovered / "keys"), ENCRYPTED_STORAGE_DIR=recovered / "objects")
    restored = create_app(config)
    restored_client = restored.test_client()
    as_user(restored_client, accounts["patient"])
    assert restored_client.get(f"/assessments/{item['id']}").get_json()["inputs"]["name"] == item["inputs"]["name"]
    assert restored_client.get(report["download_url"]).data == original
    with restored.app_context():
        db.session.remove()
        db.engine.dispose()
