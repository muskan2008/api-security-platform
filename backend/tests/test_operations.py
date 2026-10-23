"""Migration and deployment-shape regressions."""
import os
from pathlib import Path
import subprocess
import sys

import pytest
from sqlalchemy import create_engine, inspect, text
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

ROOT = Path(__file__).resolve().parents[2]


def migrate(database, *args):
    env = {**os.environ, "DATABASE_URL": "sqlite:///" + str(database),
           "DATABASE_AUTO_CREATE": "false", "APP_ENV": "test"}
    return subprocess.run([sys.executable, "-m", "app.migrate", *args],
                          cwd=ROOT / "backend", env=env, text=True, capture_output=True)


def test_migrations_create_all_production_tables_and_are_idempotent(tmp_path):
    database = tmp_path / "migration.db"
    for action in ("upgrade", "check", "upgrade"):
        result = migrate(database, action)
        assert result.returncode == 0, result.stderr
    engine = create_engine("sqlite:///" + str(database))
    try:
        tables = set(inspect(engine).get_table_names())
        assert {"scans", "users", "scan_jobs", "auth_sessions", "login_attempts",
                "scan_worker_heartbeats", "scan_queue_locks", "alembic_version"} <= tables
        from app.core.database import Base
        from app.auth import models as auth_models
        from app.services import job_service

        with engine.connect() as connection:
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()


def test_unversioned_old_schema_is_not_silently_adopted(tmp_path):
    database = tmp_path / "old.db"
    engine = create_engine("sqlite:///" + str(database))
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY)"))
    engine.dispose()
    assert migrate(database, "upgrade").returncode != 0
    result = migrate(database, "upgrade", "--baseline-existing")
    assert result.returncode != 0
    assert "Incompatible" in result.stderr


def test_schema_check_fails_on_empty_database(tmp_path):
    result = migrate(tmp_path / "empty.db", "check")
    assert result.returncode != 0
    assert "not current" in result.stderr


def test_compatible_legacy_baseline_adoption_preserves_users(tmp_path):
    from alembic import command
    from app.migrate import configuration

    database = tmp_path / "legacy-current.db"
    engine = create_engine("sqlite:///" + str(database))
    with engine.begin() as connection:
        config = configuration()
        config.attributes["connection"] = connection
        command.upgrade(config, "0001")
        connection.execute(text("DROP TABLE alembic_version"))
        connection.execute(text(
            "INSERT INTO users (email, hashed_password, is_active, is_admin) "
            "VALUES ('legacy@example.com', 'fixture-not-a-real-hash', 1, 0)"
        ))
    try:
        result = migrate(database, "upgrade", "--baseline-existing")
        assert result.returncode == 0, result.stderr
        with engine.connect() as connection:
            assert connection.execute(text("SELECT email FROM users")).scalar() == "legacy@example.com"
    finally:
        engine.dispose()


def test_current_unversioned_development_schema_can_be_adopted(tmp_path):
    from app.core.database import Base
    from app.auth import models as auth_models
    from app.services import job_service

    database = tmp_path / "current-development.db"
    engine = create_engine("sqlite:///" + str(database))
    Base.metadata.create_all(engine)
    engine.dispose()
    result = migrate(database, "upgrade", "--baseline-existing")
    assert result.returncode == 0, result.stderr
    assert migrate(database, "check").returncode == 0

def test_pre_tenancy_unversioned_schema_is_stamped_and_upgraded(tmp_path):
    """Databases created by create_all before multi-tenancy (e.g. the first Azure deploy) upgrade in place."""
    from alembic import command
    from app.migrate import configuration

    database = tmp_path / "pre-tenancy.db"
    engine = create_engine("sqlite:///" + str(database))
    with engine.begin() as connection:
        config = configuration()
        config.attributes["connection"] = connection
        command.upgrade(config, "0002")
        connection.execute(text("DROP TABLE alembic_version"))
        connection.execute(text("INSERT INTO scans (id, status, target_url, source) VALUES ('old-scan', 'completed', 'x', 'web')"))
    try:
        result = migrate(database, "upgrade", "--baseline-existing")
        assert result.returncode == 0, result.stderr
        assert migrate(database, "check").returncode == 0
        with engine.connect() as connection:
            row = connection.execute(text("SELECT id, project_id FROM scans")).one()
            assert tuple(row) == ("old-scan", None)
    finally:
        engine.dispose()
