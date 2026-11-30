"""12-Factor immutable environment configuration (`pydantic-settings`) for Aegis services."""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class AegisServiceSettings(BaseSettings):
    """Typed, fail-fast startup settings shared across control-plane and data-plane workers."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        frozen=True,
        extra="ignore",
    )

    environment: str = Field(default="production", min_length=2)
    demo_twin_enabled: bool = Field(default=True)
    tenant_id: str = Field(default="meridian-fin", min_length=2)
    issuer_url: str = Field(default="https://auth.aegis.meridian.fin")
    audience: str = Field(default="aegis-data-plane")
    max_token_ttl_seconds: int = Field(default=300, ge=30, le=300)
    db_pool_max_connections: int = Field(default=16, ge=1, le=256)
    db_statement_timeout_ms: int = Field(default=2_000, ge=100, le=60_000)
    circuit_failure_threshold: int = Field(default=5, ge=1, le=100)
    circuit_recovery_seconds: float = Field(default=15.0, gt=0.0)

    # Production external infrastructure bindings (mandatory when demo_twin_enabled=False)
    postgres_dsn: str | None = Field(default=None)
    redis_url: str | None = Field(default=None)
    upstream_oidc_issuer: str | None = Field(default=None)
    upstream_oidc_jwks_url: str | None = Field(default=None)
    sap_soap_endpoint_url: str | None = Field(default=None)
    vllm_base_url: str | None = Field(default=None)
    otlp_http_endpoint: str | None = Field(default=None)
    telemetry_max_ring_spans: int = Field(default=4_096, ge=16, le=1_000_000)

    # Optional cluster-shared signing/JWKS & PII vault keys for multi-replica pods
    broker_jwks_url: str | None = Field(default=None)
    jwt_signing_private_key_pem: str | None = Field(default=None)
    pii_vault_master_kek_hex: str | None = Field(default=None)

    # Optional offline ES256 Enterprise Edition entitlement credentials
    enterprise_license_jwt: str | None = Field(default=None)
    enterprise_public_key_pem: str | None = Field(default=None)
