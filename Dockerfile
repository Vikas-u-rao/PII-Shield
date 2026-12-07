# Production image for a single-container deployment (Railway / Render / VPS).
# Local development keeps using docker-compose.yml and the per-service Dockerfiles.

# ---------- Stage 1: build the React dashboard ----------
FROM node:20-alpine AS frontend-build

WORKDIR /ui

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# ---------- Stage 2: FastAPI + static UI ----------
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.prod.txt ./
RUN pip install --no-cache-dir -r requirements.prod.txt \
    && python -m spacy download en_core_web_sm

RUN useradd -m -u 1000 -U appuser && chown appuser:appuser /app

COPY --chown=appuser:appuser backend/ ./
COPY --from=frontend-build --chown=appuser:appuser /ui/dist ./static

USER appuser

EXPOSE 8000

# Railway/Render inject PORT; fall back to 8000 locally.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
