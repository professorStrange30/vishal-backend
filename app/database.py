from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import DATABASE_URL

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_schema() -> None:
    """Ensures all tables and v2 columns exist (safe alongside Alembic)."""
    import app.models  # noqa: F401

    Base.metadata.create_all(bind=engine)

    insp = inspect(engine)
    is_pg = engine.dialect.name == "postgresql"
    bool_false = "BOOLEAN NOT NULL DEFAULT FALSE" if is_pg else "INTEGER NOT NULL DEFAULT 0"
    bool_true = "BOOLEAN NOT NULL DEFAULT TRUE" if is_pg else "INTEGER NOT NULL DEFAULT 1"
    dt_type = "TIMESTAMP" if is_pg else "DATETIME"

    migrations = {
        "consents": [
            ("recording_enabled", bool_false),
        ],
        "calls": [
            ("call_status", "VARCHAR(32) NOT NULL DEFAULT 'completed'"),
            ("start_time", dt_type),
            ("end_time", dt_type),
        ],
        "recordings": [
            ("upload_status", "VARCHAR(32) NOT NULL DEFAULT 'synced'"),
            ("consent_status", bool_true),
            ("encrypted", bool_true),
        ],
    }

    with engine.begin() as conn:
        for table, cols in migrations.items():
            if not insp.has_table(table):
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            for col_name, col_def in cols:
                if col_name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}"))
