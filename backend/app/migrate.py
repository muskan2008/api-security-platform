"""Explicit versioned schema upgrades; never run downgrade against live data."""
import argparse
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import String, create_engine, inspect, text

from .core.database import engine

ROOT = Path(__file__).resolve().parent.parent


def configuration():
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    return config


def assert_current(db_engine):
    with db_engine.connect() as connection:
        current = MigrationContext.configure(connection).get_current_heads()
    expected = tuple(ScriptDirectory.from_config(configuration()).get_heads())
    if set(current) != set(expected):
        raise RuntimeError("Database schema is not current; run python -m app.migrate upgrade")


def _revisions():
    """Revision ids from base to head."""
    return [script.revision for script in reversed(list(ScriptDirectory.from_config(configuration()).walk_revisions()))]


def _reference_schema(revision):
    """Table -> column names produced by upgrading an empty SQLite database to `revision`."""
    reference_engine = create_engine("sqlite://")
    try:
        with reference_engine.connect() as connection:
            config = configuration()
            config.attributes["connection"] = connection
            command.upgrade(config, revision)
            connection.commit()
            inspector = inspect(connection)
            return {name: {column["name"] for column in inspector.get_columns(name)}
                    for name in inspector.get_table_names() if name != "alembic_version"}
    finally:
        reference_engine.dispose()


def _matching_revision(connection, tables):
    """Latest revision whose tables and columns exactly match an unversioned database."""
    inspector = inspect(connection)
    references = {revision: _reference_schema(revision) for revision in _revisions()}
    known = set().union(*(set(reference) for reference in references.values()))
    actual = {name: {column["name"] for column in inspector.get_columns(name)} for name in tables & known}
    matches = [revision for revision, reference in references.items() if reference == actual]
    return matches[-1] if matches else None


def _check_table(connection, table):
    inspector = inspect(connection)
    actual = {col["name"]: col for col in inspector.get_columns(table.name)}
    if set(actual) != set(table.columns.keys()):
        raise RuntimeError(f"Incompatible existing table: {table.name}; manual migration required")
    for column in table.columns:
        existing = actual[column.name]
        if existing["type"]._type_affinity != column.type._type_affinity:
            raise RuntimeError(f"Incompatible type: {table.name}.{column.name}")
        if existing["nullable"] != column.nullable:
            raise RuntimeError(f"Incompatible nullability: {table.name}.{column.name}")
        if isinstance(column.type, String) and getattr(existing["type"], "length", None) != column.type.length:
            raise RuntimeError(f"Incompatible length: {table.name}.{column.name}")
    expected_pk = [column.name for column in table.primary_key.columns]
    if inspector.get_pk_constraint(table.name)["constrained_columns"] != expected_pk:
        raise RuntimeError(f"Incompatible primary key: {table.name}")
    indexes = {(tuple(index["column_names"]), index["unique"]) for index in inspector.get_indexes(table.name)}
    expected_indexes = {(tuple(column.name for column in index.columns), bool(index.unique))
                        for index in table.indexes}
    if indexes != expected_indexes:
        raise RuntimeError(f"Incompatible indexes: {table.name}")
    actual_foreign_keys = {
        (tuple(key["constrained_columns"]), key["referred_table"], tuple(key["referred_columns"]),
         key.get("options", {}).get("ondelete"))
        for key in inspector.get_foreign_keys(table.name)
    }
    expected_foreign_keys = {
        (tuple(element.parent.name for element in constraint.elements),
         constraint.elements[0].column.table.name,
         tuple(element.column.name for element in constraint.elements), constraint.ondelete)
        for constraint in table.foreign_key_constraints
    }
    if actual_foreign_keys != expected_foreign_keys:
        raise RuntimeError(f"Incompatible foreign keys: {table.name}")


def upgrade(*, baseline_existing=False):
    from .auth import models as auth_models
    from .models import scan_job

    config = configuration()
    with engine.connect() as connection:
        # Serialize schema changes across deploy processes on PostgreSQL.
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_lock(728104211)"))
            connection.commit()
        try:
            config.attributes["connection"] = connection
            tables = set(inspect(connection).get_table_names())
            if tables and "alembic_version" not in tables:
                if not baseline_existing:
                    raise RuntimeError("Unversioned database: back up, inspect, then explicitly baseline")
                from .models import models, tenancy
                from .core.database import Base

                revision = _matching_revision(connection, tables)
                if revision is None:
                    raise RuntimeError("Incompatible existing schema: it matches no migration revision; "
                                       "manual migration required")
                reference = _reference_schema(revision)
                for table in Base.metadata.sorted_tables:
                    # Strictly check tables whose shape has not changed since the matched revision.
                    if table.name in tables and reference.get(table.name) == set(table.columns.keys()):
                        _check_table(connection, table)
                command.stamp(config, revision)
            connection.commit()
            command.upgrade(config, "head")
            connection.commit()
        finally:
            if connection.dialect.name == "postgresql":
                connection.execute(text("SELECT pg_advisory_unlock(728104211)"))
                connection.commit()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["upgrade", "check"])
    parser.add_argument("--baseline-existing", action="store_true")
    args = parser.parse_args()
    if args.action == "check":
        assert_current(engine)
    else:
        upgrade(baseline_existing=args.baseline_existing)


if __name__ == "__main__":
    main()
