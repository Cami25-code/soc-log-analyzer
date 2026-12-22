from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

import soc_analyzer.orm  # noqa: F401  (enregistre les tables auprès de Base)
from soc_analyzer import __version__
from soc_analyzer.api.routes import router
from soc_analyzer.db import Base, engine


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title="SOC Log Analyzer API", version=__version__, lifespan=lifespan)


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(router)
