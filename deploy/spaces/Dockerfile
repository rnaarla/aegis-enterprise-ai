# Zero-Dollar ($0.00) Hugging Face Spaces Wrapper Dockerfile
# Copy to repository root `Dockerfile` when pushing to a Free Hugging Face Docker Space (`app_port: 8080`).
# Reuses the hardened multi-stage build and launches the `demo-twin` Buyer Workbench on port 8080.
FROM python:3.13-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml requirements.lock LICENSE NOTICE README.md ./
COPY packages ./packages
COPY services ./services
COPY enterprise ./enterprise

RUN python -m venv /opt/aegis-venv && \
    /opt/aegis-venv/bin/pip install --no-cache-dir -c requirements.lock .

FROM python:3.13-slim-bookworm AS space-demo
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates tesseract-ocr && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -m -u 1000 user && \
    mkdir -p /opt/aegis/offline-cache && \
    chown -R 1000:1000 /opt/aegis

COPY --from=builder --chown=1000:1000 /opt/aegis-venv /opt/aegis-venv
COPY --chown=1000:1000 LICENSE NOTICE /opt/aegis/
COPY --chown=1000:1000 packages /opt/aegis/packages
COPY --chown=1000:1000 services /opt/aegis/services
COPY --chown=1000:1000 enterprise /opt/aegis/enterprise
COPY --chown=1000:1000 enterprise_twin /opt/aegis/enterprise_twin
COPY --chown=1000:1000 deploy /opt/aegis/deploy
COPY --chown=1000:1000 apps/admin_portal/public /opt/aegis/apps/admin_portal/public

WORKDIR /opt/aegis
USER 1000:1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_OFFLINE=1 \
    PYTHONPATH="/opt/aegis/packages:/opt/aegis/services:/opt/aegis/enterprise:/opt/aegis" \
    PATH="/opt/aegis-venv/bin:$PATH" \
    AEGIS_ENVIRONMENT="demo" \
    AEGIS_DEMO_TWIN_ENABLED="true" \
    AEGIS_SERVICE_NAME="demo-workbench" \
    PORT="8080"

EXPOSE 8080
CMD ["sh", "-c", "exec uvicorn runtime_host.bootstrap:create_service_app_from_env --factory --host 0.0.0.0 --port ${PORT:-8080} --timeout-graceful-shutdown 25"]
