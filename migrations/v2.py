"""Non-destructive v2 bootstrap. Legacy databases are imported explicitly."""
from sqlalchemy import inspect, text
from db.base import db
from models import SchemaMigration


def initialize():
    # Serialize first boot across Gunicorn workers, including schema registration.
    if db.engine.dialect.name == "sqlite":
        db.session.execute(text("BEGIN IMMEDIATE"))
    connection = db.session.connection()
    tables = inspect(connection).get_table_names()
    if "users" in tables and "role" not in {column["name"] for column in inspect(connection).get_columns("users")}:
        raise ValueError("Legacy database detected. Use a separate v2 database and migrate-legacy.")
    legacy = {"stroke_records", "private_documents", "access_requests"}
    db.metadata.create_all(connection, tables=[table for name, table in db.metadata.tables.items() if name not in legacy])
    if not db.session.get(SchemaMigration, "v2_baseline"):
        db.session.add(SchemaMigration(version="v2_baseline"))
    db.session.commit()
