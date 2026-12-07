from dotenv import load_dotenv
load_dotenv()

from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.db.database import Base, engine
from app.db import models  # Ensure all SQLAlchemy models are registered
from app.api.routes_proxy import router as proxy_router
from app.api.routes_admin import router as admin_router
from app.api.routes_analytics import router as analytics_router

# Auto-create tables on startup (especially helpful for local sqlite development)
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="PIIShield API",
    description="India-aware, Fail-Closed PII Protection Gateway for LLMs",
    version="0.1.0",
)

# CORS Middleware (configured for local frontend development)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Health endpoint
@app.get("/health", tags=["Health"])
async def health_check():
    """Basic health check endpoint."""
    return {"status": "ok", "service": "PIIShield API", "version": "0.1.0"}


# Router Registrations
app.include_router(proxy_router, prefix="/api/v1/proxy", tags=["Proxy Gateway"])
app.include_router(admin_router, prefix="/api/v1/admin", tags=["Admin"])
app.include_router(analytics_router, prefix="/api/v1/analytics", tags=["Analytics & Audit"])

# Serve the built React dashboard when present (single-container production deploy).
# Local development keeps using the Vite dev server, so this mount is skipped
# when the static build directory does not exist.
_frontend_dist = Path(__file__).resolve().parent.parent / "static"
if _frontend_dist.is_dir():
    app.mount("/", StaticFiles(directory=_frontend_dist, html=True), name="frontend")
