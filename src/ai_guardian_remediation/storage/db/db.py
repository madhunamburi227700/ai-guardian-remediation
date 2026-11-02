import logging
import time

from sqlalchemy import Enum as SAEnum, create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy.schema import CreateColumn
from ai_guardian_remediation.config import settings

logger = logging.getLogger(__name__)

Base = declarative_base()


def log_db_call(operation: str, started: float, error: Exception | None = None) -> None:
    """Log the outcome and duration of one database write.

    ``started`` is a ``time.monotonic()`` value taken before the call.
    """
    fields = {
        "provider": "db",
        "operation": operation,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }
    if error is None:
        logger.info("DB %s succeeded", operation, extra={**fields, "outcome": "success"})
    else:
        logger.error(
            "DB %s failed: %s", operation, error,
            extra={**fields, "outcome": "failure", "error_type": type(error).__name__},
            exc_info=error,
        )

Session = None

if settings.DATABASE_URL:
    engine = create_engine(
        settings.DATABASE_URL,
        pool_pre_ping=True,
        pool_recycle=1800,
    )
    Session = sessionmaker(bind=engine)
    # session = Session()


def ensure_table_schema(engine, table) -> None:
    """Create ``table`` if missing, then add any columns defined on the model
    but absent from the live table. Idempotent — safe to run on every startup.

    Additive only: it never drops or retypes an existing column. A newly added
    column that is ``NOT NULL`` without a server default cannot be added to a
    table that already has rows — give such columns a ``server_default``.
    """
    try:
        table.create(bind=engine, checkfirst=True)
    except Exception as exc:
        logger.error("Failed to create table %s: %s", table.name, exc)
        return

    try:
        existing = {col["name"] for col in inspect(engine).get_columns(table.name)}
    except Exception as exc:
        logger.error("Failed to inspect table %s: %s", table.name, exc)
        return

    missing = [col for col in table.columns if col.name not in existing]
    for column in missing:
        try:
            # Make sure a backing type (e.g. a PG ENUM) exists before it is used.
            create_type = getattr(column.type, "create", None)
            if callable(create_type):
                try:
                    create_type(bind=engine, checkfirst=True)
                except Exception:
                    logger.warning(
                        "Could not create backing DB type for column %s.%s",
                        table.name, column.name, exc_info=True,
                    )

            column_ddl = CreateColumn(column).compile(dialect=engine.dialect)
            with engine.begin() as conn:
                conn.execute(
                    text(f"ALTER TABLE {table.name} ADD COLUMN {column_ddl}")
                )
            logger.info("Added missing column %s.%s", table.name, column.name)
        except Exception as exc:
            logger.error(
                "Failed to add column %s.%s: %s", table.name, column.name, exc
            )

    # Add any indexes defined on the model but missing from the live table.
    # table.create(checkfirst=True) above is a no-op once the table already
    # exists, so a newly added Index needs to be applied separately here.
    try:
        existing_indexes = {
            idx["name"] for idx in inspect(engine).get_indexes(table.name)
        }
    except Exception as exc:
        logger.error("Failed to inspect indexes for table %s: %s", table.name, exc)
        existing_indexes = None

    if existing_indexes is not None:
        for index in table.indexes:
            if index.name in existing_indexes:
                continue
            try:
                index.create(bind=engine, checkfirst=True)
                logger.info("Added missing index %s on %s", index.name, table.name)
            except Exception as exc:
                logger.error(
                    "Failed to add index %s on %s: %s", index.name, table.name, exc
                )

    # Backfill enum values added to the model since the PG type was created.
    for column in table.columns:
        if not isinstance(column.type, SAEnum) or not column.type.name:
            continue
        for value in column.type.enums:
            try:
                # ADD VALUE cannot run inside a transaction block (PG < 12) and
                # must be committed before the value is used, so use AUTOCOMMIT.
                with engine.connect().execution_options(
                    isolation_level="AUTOCOMMIT"
                ) as conn:
                    conn.execute(
                        text(
                            f'ALTER TYPE {column.type.name} '
                            f"ADD VALUE IF NOT EXISTS '{value}'"
                        )
                    )
            except Exception as exc:
                logger.error(
                    "Failed to add enum value %s.%s: %s",
                    column.type.name,
                    value,
                    exc,
                )
