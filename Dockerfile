# syntax=docker/dockerfile:1.7
# Multi-stage build producing a minimal, non-root runtime image for CLI, API, Worker, and Web UI.

FROM node:22-alpine AS web-builder
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src ./src
RUN npm run build

FROM python:3.12-slim AS builder
WORKDIR /app
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY pyproject.toml README.md alembic.ini ./
COPY mcpscan ./mcpscan
RUN python -m pip install --upgrade pip build && \
    python -m build --wheel && \
    pip install "dist/"*.whl "$(ls dist/*.whl)[api,semantic]"

FROM python:3.12-slim AS runtime
RUN useradd --create-home --uid 10001 scanner
WORKDIR /work
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin/mcpscan /usr/local/bin/mcpscan
COPY --from=builder /usr/local/bin/uvicorn /usr/local/bin/uvicorn
COPY --from=builder /usr/local/bin/alembic /usr/local/bin/alembic
COPY --from=web-builder /web/dist /app/web/dist
COPY alembic.ini /work/alembic.ini
COPY mcpscan/db/migrations /work/mcpscan/db/migrations
RUN chown -R scanner:scanner /work /app
USER scanner
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)" || exit 1
ENTRYPOINT ["mcpscan"]
CMD ["--help"]
