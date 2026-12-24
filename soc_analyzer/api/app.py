from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

import soc_analyzer.orm  # noqa: F401  (enregistre les tables auprès de Base)
from soc_analyzer import __version__
from soc_analyzer.api.routes import router
from soc_analyzer.db import Base, engine

STATIC_DIR = Path(__file__).parent / "static"

# CSP stricte pour le dashboard uniquement : /docs (Swagger) charge ses scripts depuis un CDN
# et casserait avec cette politique.
DASHBOARD_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title="SOC Log Analyzer API", version=__version__, lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    path = request.url.path
    if path == "/" or path.startswith("/static/"):
        response.headers["Content-Security-Policy"] = DASHBOARD_CSP
    return response


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC_DIR / "index.html")


app.include_router(router)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
