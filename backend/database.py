import ipaddress
import re
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker, declarative_base

from backend.config import DATABASE_URL, IS_SQLITE

_engine_kwargs: dict = {"future": True}
if IS_SQLITE:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_engine(DATABASE_URL, **_engine_kwargs)


def _cidr_match(ip_str: str | None, cidr_str: str | None) -> int:
    if not ip_str or not cidr_str:
        return 0
    try:
        return 1 if ipaddress.ip_address(ip_str) in ipaddress.ip_network(cidr_str, strict=False) else 0
    except ValueError:
        return 0


def _regexp_match(pattern: str | None, value: str | None) -> int:
    if pattern is None or value is None:
        return 0
    try:
        return 1 if re.search(pattern, str(value), re.IGNORECASE) else 0
    except re.error:
        return 0


if IS_SQLITE:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()
        dbapi_connection.create_function("cidr_match", 2, _cidr_match)
        dbapi_connection.create_function("regexp", 2, _regexp_match)


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _migrate_sqlite_columns():
    migrations = {
        "captures": [
            ("processed_packets", "INTEGER NOT NULL DEFAULT 0"),
            ("progress_pct", "FLOAT NOT NULL DEFAULT 0.0"),
            ("linktype", "INTEGER NOT NULL DEFAULT 1"),
            ("legal_hold", "BOOLEAN NOT NULL DEFAULT 0"),
            ("keylog_path", "VARCHAR(1024)"),
            ("sensor_name", "VARCHAR(128)"),
            ("file_sha256", "VARCHAR(64)"),
        ],
        "packets": [
            ("linktype", "INTEGER NOT NULL DEFAULT 1"),
        ],
        "map_zone_meta": [
            ("x", "FLOAT"),
            ("y", "FLOAT"),
            ("pinned", "BOOLEAN NOT NULL DEFAULT 0"),
        ],
        "case_rules": [
            ("auto_legal_hold", "BOOLEAN NOT NULL DEFAULT 0"),
            ("notify_webhook", "BOOLEAN NOT NULL DEFAULT 0"),
        ],
    }
    with engine.begin() as conn:
        for table, cols in migrations.items():
            existing = {
                row[1]
                for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()
            }
            for col_name, col_def in cols:
                if col_name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}"))


def init_db():
    from backend import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    if IS_SQLITE:
        _migrate_sqlite_columns()
