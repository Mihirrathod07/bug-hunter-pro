from sqlalchemy import create_engine, inspect, text, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase

from app.config import settings

@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, connection_record):
    # SQLite disables FK enforcement by default; enable it on every connection.
    if dbapi_connection.__class__.__module__.split(".")[0] == "sqlite3":
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


class Base(DeclarativeBase):
    pass


def _migrate_refresh_tokens_fk():
    """Safely add ON DELETE CASCADE to legacy SQLite refresh_tokens tables."""
    if not settings.database_url.startswith("sqlite"):
        return

    raw = engine.raw_connection()
    db = raw.driver_connection

    try:
        table_exists = db.execute("""
            SELECT 1 FROM sqlite_master
            WHERE type='table' AND name='refresh_tokens'
        """).fetchone()

        if not table_exists:
            return

        fk_rows = db.execute("PRAGMA foreign_key_list(refresh_tokens)").fetchall()

        if (
            len(fk_rows) == 1
            and fk_rows[0][2] == "users"
            and fk_rows[0][3] == "user_id"
            and fk_rows[0][4] == "id"
            and str(fk_rows[0][6]).upper() == "CASCADE"
        ):
            return

        expected_columns = [
            "id", "user_id", "token_hash", "family_id",
            "expires_at", "revoked", "created_at",
        ]
        actual_columns = [
            row[1] for row in db.execute(
                "PRAGMA table_info(refresh_tokens)"
            ).fetchall()
        ]
        if actual_columns != expected_columns:
            raise RuntimeError(
                "Unexpected refresh_tokens columns; migration aborted: "
                + repr(actual_columns)
            )

        expected_indexes = {
            "ix_refresh_tokens_family_id",
            "ix_refresh_tokens_token_hash",
            "ix_refresh_tokens_user_id",
        }
        index_rows = db.execute("""
            SELECT name, sql FROM sqlite_master
            WHERE type='index' AND tbl_name='refresh_tokens'
              AND sql IS NOT NULL
            ORDER BY name
        """).fetchall()

        if {row[0] for row in index_rows} != expected_indexes:
            raise RuntimeError(
                "Unexpected refresh_tokens indexes; migration aborted."
            )

        if len(fk_rows) != 1 or (
            fk_rows[0][2:5] != ("users", "user_id", "id")
        ):
            raise RuntimeError(
                "Unexpected refresh_tokens foreign key; migration aborted."
            )

        violations = db.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise RuntimeError(
                "Existing foreign-key violations detected; migration aborted: "
                + repr(violations[:10])
            )

        # SQLite requires FK enforcement to be disabled outside a transaction
        # while rebuilding a table that has dependent constraints.
        db.execute("PRAGMA foreign_keys=OFF")
        db.execute("BEGIN IMMEDIATE")

        db.execute("""
            CREATE TABLE refresh_tokens_new (
                id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                token_hash VARCHAR(64) NOT NULL,
                family_id VARCHAR(64) NOT NULL,
                expires_at DATETIME NOT NULL,
                revoked BOOLEAN NOT NULL,
                created_at DATETIME NOT NULL,
                PRIMARY KEY (id),
                FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
            )
        """)

        db.execute("""
            INSERT INTO refresh_tokens_new (
                id, user_id, token_hash, family_id,
                expires_at, revoked, created_at
            )
            SELECT
                id, user_id, token_hash, family_id,
                expires_at, revoked, created_at
            FROM refresh_tokens
        """)

        db.execute("DROP TABLE refresh_tokens")
        db.execute(
            "ALTER TABLE refresh_tokens_new RENAME TO refresh_tokens"
        )

        for _, index_sql in index_rows:
            db.execute(index_sql)

        db.commit()
        db.execute("PRAGMA foreign_keys=ON")

        migrated_fk = db.execute(
            "PRAGMA foreign_key_list(refresh_tokens)"
        ).fetchall()
        if (
            len(migrated_fk) != 1
            or str(migrated_fk[0][6]).upper() != "CASCADE"
        ):
            raise RuntimeError("Refresh-token FK migration verification failed.")

        violations = db.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise RuntimeError(
                "Foreign-key check failed after migration: "
                + repr(violations[:10])
            )

    except Exception:
        if db.in_transaction:
            db.rollback()
        raise
    finally:
        try:
            db.execute("PRAGMA foreign_keys=ON")
        finally:
            raw.close()


def ensure_schema():
    """Apply safe, idempotent SQLite schema updates."""
    if not settings.database_url.startswith("sqlite"):
        return

    _migrate_refresh_tokens_fk()

    insp = inspect(engine)
    existing = (
        {c["name"] for c in insp.get_columns("findings")}
        if insp.has_table("findings") else set()
    )
    if "validation_note" not in existing:
        with engine.begin() as conn:
            conn.execute(
                text("ALTER TABLE findings ADD COLUMN validation_note TEXT DEFAULT ''")
            )


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
