"""Outer Composition Root (`IoC / Dependency Injection`) wiring all 8 ASGI services."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI

from aegis_core.ports import AgentRegistryPort, IdentityProviderPort
from aegis_core.settings import AegisServiceSettings
from runtime_host.service_builders import (
    SERVICE_APP_BUILDERS,
    build_runtime_infrastructure_context,
)
from runtime_host.service_builders import (
    _DemoEchoChatBackend as _DemoEchoChatBackend,
)
from runtime_host.service_builders import (
    _DemoInMemoryRetrievalStore as _DemoInMemoryRetrievalStore,
)

_CANONICAL_SERVICE_ALIASES: dict[str, str] = {
    "sso-broker": "sso-delegation-broker",
    "sso-delegation-broker": "sso-delegation-broker",
    "secure-rag": "secure-rag-engine",
    "secure-rag-engine": "secure-rag-engine",
    "mcp-erp": "mcp-erp-bridge",
    "mcp-erp-bridge": "mcp-erp-bridge",
    "pii-proxy": "pii-unmasking-proxy",
    "pii-unmasking-proxy": "pii-unmasking-proxy",
    "temporal-gate": "temporal-approval-gate",
    "temporal-approval-gate": "temporal-approval-gate",
    "edge-triage": "edge-triage-router",
    "edge-triage-router": "edge-triage-router",
    "finops": "finops-telemetry",
    "finops-telemetry": "finops-telemetry",
    "admin-portal": "admin-control-plane",
    "admin-control-plane": "admin-control-plane",
    "demo": "demo-workbench",
    "demo-workbench": "demo-workbench",
}


def _enforce_production_prerequisites(
    settings: AegisServiceSettings,
    *,
    redis_client_override: Any,
    idp_override: IdentityProviderPort | None,
) -> None:
    """Fail closed if production enclave mode (`AEGIS_DEMO_TWIN_ENABLED=false`) lacks DSNs/OIDC."""
    if settings.demo_twin_enabled:
        return
    if not settings.postgres_dsn:
        raise RuntimeError("Production mode (AEGIS_DEMO_TWIN_ENABLED=false) requires AEGIS_POSTGRES_DSN")
    if not settings.redis_url and redis_client_override is None:
        raise RuntimeError("Production mode (AEGIS_DEMO_TWIN_ENABLED=false) requires AEGIS_REDIS_URL")
    if idp_override is None and not (settings.upstream_oidc_issuer and settings.upstream_oidc_jwks_url):
        raise RuntimeError(
            "Production mode requires AEGIS_UPSTREAM_OIDC_ISSUER & AEGIS_UPSTREAM_OIDC_JWKS_URL"
        )


def create_service_app_from_env(
    service_name: str | None = None,
    *,
    settings_override: AegisServiceSettings | None = None,
    redis_client_override: Any = None,
    idp_override: IdentityProviderPort | None = None,
    agent_registry_override: AgentRegistryPort | None = None,
) -> FastAPI:
    """Zero-argument ASGI `--factory` entrypoint used by Kubernetes / Docker `uvicorn`."""
    settings = settings_override or AegisServiceSettings()
    raw_target = (service_name or os.environ.get("AEGIS_SERVICE_NAME", "sso-delegation-broker")).strip().lower()
    target = _CANONICAL_SERVICE_ALIASES.get(raw_target)
    if target is None:
        raise ValueError(f"Unknown AEGIS_SERVICE_NAME: {raw_target!r}")

    if target == "demo-workbench":
        from runtime_host.demo_workbench import build_demo_workbench_app

        return build_demo_workbench_app(settings)

    _enforce_production_prerequisites(
        settings, redis_client_override=redis_client_override, idp_override=idp_override
    )
    ctx = build_runtime_infrastructure_context(
        target=target,
        settings=settings,
        redis_client_override=redis_client_override,
        idp_override=idp_override,
        agent_registry_override=agent_registry_override,
    )
    return SERVICE_APP_BUILDERS[target](ctx)
