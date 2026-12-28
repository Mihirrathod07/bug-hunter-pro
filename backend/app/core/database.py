from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, DeclarativeBase

from app.config import settings

connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


class Base(DeclarativeBase):
    pass


def ensure_schema():
    """Add columns introduced in later phases to existing SQLite databases."""
    if not settings.database_url.startswith("sqlite"):
        return
    insp = inspect(engine)
    existing = {c["name"] for c in insp.get_columns("findings")} if insp.has_table("findings") else set()
    if "validation_note" not in existing:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE findings ADD COLUMN validation_note TEXT DEFAULT ''"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
