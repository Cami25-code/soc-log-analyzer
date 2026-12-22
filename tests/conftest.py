from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import soc_analyzer.orm  # noqa: F401
from soc_analyzer.api.app import app
from soc_analyzer.db import Base, get_db, normalize_url


@pytest.fixture()
def client():
    """SQLite en mémoire par défaut ; PostgreSQL réel si TEST_DATABASE_URL est défini (CI)."""
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        engine = create_engine(normalize_url(url))
    else:
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def override_get_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)  # sans « with » : le lifespan (create_all sur la vraie base) n'est pas lancé
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()
