# =============================================================================
# Aegis Enterprise AI — Hardened Multi-Stage Non-Root Container Image (UID 65532)
# Supports zero-egress air-gapped execution (`HF_HUB_OFFLINE=1`, read-only rootfs)
# Targets:
#   - prod-runtime : Hardened production image (excludes enterprise_twin & tests)
#   - demo-twin    : Synthetic PoV sandbox image extending prod-runtime
# =============================================================================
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

# -----------------------------------------------------------------------------
# Production Runtime Target (Fail-Closed: Twin Disabled, Rootless UID/GID 65532)
# -----------------------------------------------------------------------------
FROM python:3.13-slim-bookworm AS prod-runtime

RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        tesseract-ocr && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -g 65532 nonroot && \
    useradd -u 65532 -g 65532 -d /nonexistent -s /usr/sbin/nologin nonroot && \
    mkdir -p /opt/aegis/offline-cache /opt/aegis/scripts && \
    chown -R 65532:65532 /opt/aegis

COPY --from=builder --chown=65532:65532 /opt/aegis-venv /opt/aegis-venv
COPY --chown=65532:65532 LICENSE NOTICE /opt/aegis/
COPY --chown=65532:65532 packages /opt/aegis/packages
COPY --chown=65532:65532 services /opt/aegis/services
COPY --chown=65532:65532 enterprise /opt/aegis/enterprise
COPY --chown=65532:65532 scripts/run_vpc_chaos_gameday.py /opt/aegis/scripts/run_vpc_chaos_gameday.py
COPY --chown=65532:65532 apps/admin_portal/public /opt/aegis/apps/admin_portal/public

WORKDIR /opt/aegis

ARG AEGIS_SERVICE_NAME="sso-delegation-broker"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_OFFLINE=1 \
    TIKTOKEN_CACHE_DIR=/opt/aegis/offline-cache \
    PYTHONPATH="/opt/aegis/packages:/opt/aegis/services:/opt/aegis/enterprise:/opt/aegis" \
    PATH="/opt/aegis-venv/bin:$PATH" \
    AEGIS_SERVICE_NAME=${AEGIS_SERVICE_NAME} \
    AEGIS_ENVIRONMENT="production" \
    AEGIS_DEMO_TWIN_ENABLED="false" \
    AEGIS_PORT="8080"

USER 65532:65532
EXPOSE 8080
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; port = int(os.environ.get('AEGIS_PORT', '8080')); urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=2)"]

CMD ["sh", "-c", "exec uvicorn runtime_host.bootstrap:create_service_app_from_env --factory --host 0.0.0.0 --port ${AEGIS_PORT:-8080} --timeout-graceful-shutdown 25"]

# -----------------------------------------------------------------------------
# Optional Demo-Twin Target (Isolated Synthetic PoV Sandbox Only)
# -----------------------------------------------------------------------------
FROM prod-runtime AS demo-twin

COPY --chown=65532:65532 enterprise_twin /opt/aegis/enterprise_twin
COPY --chown=65532:65532 deploy /opt/aegis/deploy

ENV AEGIS_ENVIRONMENT="demo" \
    AEGIS_DEMO_TWIN_ENABLED="true" \
    AEGIS_SERVICE_NAME="demo-workbench"

USER 65532:65532

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; port = int(os.environ.get('PORT') or os.environ.get('AEGIS_PORT', '8080')); urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=2)"]

CMD ["sh", "-c", "exec uvicorn runtime_host.bootstrap:create_service_app_from_env --factory --host 0.0.0.0 --port ${PORT:-${AEGIS_PORT:-8080}} --timeout-graceful-shutdown 25"]
