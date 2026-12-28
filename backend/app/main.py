from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pathlib import Path
from app.config import settings
from app.core.database import Base, engine, ensure_schema
from app.api.router import api_router
import app.models.all_models  # noqa: F401

app = FastAPI(title=settings.app_name, version=settings.app_version)

@app.middleware("http")
async def no_cache_ui(request: Request, call_next):
    # Always serve the latest console HTML/JS so live-progress fixes take effect
    # immediately without relying on a manual hard refresh.
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    return response

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8000", "http://127.0.0.1:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)
    ensure_schema()

@app.get("/health")
def health():
    return {"status": "ok", "app": settings.app_name, "version": settings.app_version}

@app.get("/v1/models")
def ide_model_probe_compat():
    # Some IDE AI extensions auto-discover local OpenAI-compatible servers on
    # common ports (e.g. 8000) and poll GET /v1/models. Return an empty model
    # list instead of 404 so those probes don't spam the server access log.
    return {"object": "list", "data": []}

app.include_router(api_router, prefix=settings.api_prefix)

static_dir = Path(__file__).resolve().parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

@app.get("/")
def index():
    index_file = static_dir / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {"message": "BugHunter Pro API running", "docs": "/docs"}
