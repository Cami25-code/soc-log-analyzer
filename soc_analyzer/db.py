"""Connexion à la base : SQLite par défaut (dev), PostgreSQL via DATABASE_URL (Docker, Railway)."""
from __future__ import annotations

import os

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DEFAULT_DATABASE_URL = "sqlite:///./soc_analyzer.db"


class Base(DeclarativeBase):
    pass


def normalize_url(url: str) -> str:
    # Railway / Heroku donnent « postgres://… » : SQLAlchemy 2 n'accepte plus ce nom.
    if url.startswith("postgres://"):
        return "postgresql+psycopg2://" + url[len("postgres://"):]
    return url


def make_engine(url: str) -> Engine:
    url = normalize_url(url)
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    return create_engine(url, pool_pre_ping=True, **kwargs)


engine = make_engine(os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL))
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
