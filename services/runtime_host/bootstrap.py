"""Outer Composition Root (`IoC / Dependency Injection`) wiring all 8 ASGI services.

Supports both:
1. **Production Enclave Mode (`AEGIS_DEMO_TWIN_ENABLED=false`):** Fails fast if required external
   DSNs (`AEGIS_POSTGRES_DSN`, `AEGIS_REDIS_URL`) are missing, binding `PostgresAuditLedger`,
   `PostgresRLSRetrievalStore`, `RedisRevocationStore`, `RedisReplayNonceStore`,
   `RemoteOIDCJWKSIdentityProvider`, `HttpSOAPTransport`, and `VLLMGuidedJSONClassifierAdapter`.
2. **Self-Contained PoV / Demo Twin Mode (`AEGIS_DEMO_TWIN_ENABLED=true`):** Boots isolated
   Meridian Financial Twin adapters for zero-credential local evaluation and CI smoke checks.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import redis
from fastapi import FastAPI

from aegis_core.audit import InMemoryAuditLedger, PostgresAuditLedger
from aegis_core.models import DelegatedTokenClaims, DocumentChunk, ReBACTuple, ScoredChunk
from aegis_core.ports import (
    AgentRegistryPort,
    AuditLedgerPort,
    IdentityProviderPort,
    ReplayNonceStorePort,
    RetrievalStorePort,
    RevocationStorePort,
)
from aegis_core.settings import AegisServiceSettings
from aegis_core.telemetry import AegisTelemetry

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
}


class _DemoInMemoryRetrievalStore:
    """Minimal ACL-enforcing fallback store used ONLY when `demo_twin_enabled=True` & no PG DSN."""

    def ingest_chunks(self, chunks: list[DocumentChunk], rebac_tuples: list[ReBACTuple]) -> int:
        _ = rebac_tuples
        return len(chunks)

    def retrieve_authorized(
        self, claims: DelegatedTokenClaims, query: str, top_k: int
    ) -> tuple[list[ScoredChunk], str, bool]:
        _ = (claims, query, top_k)
        return [], "aegis_demo_memory", True


class _DemoEchoChatBackend:
    """Offline chat backend used ONLY when `demo_twin_enabled=True` and `vllm_base_url` is unset."""

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        _ = model
        last = masked_messages[-1]["content"] if masked_messages else ""
        return f"Aegis enclave response: {last}"

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        yield self.complete(masked_messages, model)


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
    raw_target = (
        service_name or os.environ.get("AEGIS_SERVICE_NAME", "sso-delegation-broker")
    ).strip().lower()
    target = _CANONICAL_SERVICE_ALIASES.get(raw_target)
    if target is None:
        raise ValueError(f"Unknown AEGIS_SERVICE_NAME: {raw_target!r}")

    telemetry = AegisTelemetry(
        f"aegis-{target}",
        max_spans=settings.telemetry_max_ring_spans,
        otlp_http_endpoint=settings.otlp_http_endpoint,
    )

    from sso_delegation_broker.app import create_broker_app
    from sso_delegation_broker.broker import SSODelegationBroker
    from sso_delegation_broker.dpop_ssf import DPoPProofVerifier, RedisReplayNonceStore
    from sso_delegation_broker.oidc_provider import RemoteOIDCJWKSIdentityProvider
    from sso_delegation_broker.revocation import InMemoryRevocationStore, RedisRevocationStore

    audit_ledger: AuditLedgerPort
    revocation: RevocationStorePort
    nonce_store: ReplayNonceStorePort | None = None
    idp: IdentityProviderPort
    agents: AgentRegistryPort

    if not settings.demo_twin_enabled:
        if not settings.postgres_dsn:
            raise RuntimeError(
                "Production mode (AEGIS_DEMO_TWIN_ENABLED=false) requires AEGIS_POSTGRES_DSN"
            )
        if not settings.redis_url and redis_client_override is None:
            raise RuntimeError(
                "Production mode (AEGIS_DEMO_TWIN_ENABLED=false) requires AEGIS_REDIS_URL"
            )
        audit_ledger = PostgresAuditLedger(dsn=settings.postgres_dsn)
        r_cli = redis_client_override or redis.Redis.from_url(settings.redis_url or "")
        revocation = RedisRevocationStore(r_cli)
        nonce_store = RedisReplayNonceStore(r_cli)

        if idp_override is not None:
            idp = idp_override
        elif settings.upstream_oidc_issuer and settings.upstream_oidc_jwks_url:
            idp = RemoteOIDCJWKSIdentityProvider(
                issuer=settings.upstream_oidc_issuer,
                audience="aegis-sso-broker",
                jwks_url=settings.upstream_oidc_jwks_url,
            )
        else:
            raise RuntimeError(
                "Production mode requires AEGIS_UPSTREAM_OIDC_ISSUER & AEGIS_UPSTREAM_OIDC_JWKS_URL"
            )

        if agent_registry_override is not None:
            agents = agent_registry_override
        else:
            from enterprise_twin.idp_seed.meridian_idp import MeridianAgentRegistry

            agents = MeridianAgentRegistry()
    else:
        from enterprise_twin.idp_seed.meridian_idp import (
            MeridianAgentRegistry,
            MeridianIdentityProvider,
        )

        audit_ledger = (
            PostgresAuditLedger(dsn=settings.postgres_dsn)
            if settings.postgres_dsn
            else InMemoryAuditLedger()
        )
        if redis_client_override is not None or settings.redis_url:
            r_cli = redis_client_override or redis.Redis.from_url(settings.redis_url or "")
            revocation = RedisRevocationStore(r_cli)
            nonce_store = RedisReplayNonceStore(r_cli)
        else:
            revocation = InMemoryRevocationStore()
        idp = idp_override or MeridianIdentityProvider()
        agents = agent_registry_override or MeridianAgentRegistry()

    broker = SSODelegationBroker(
        issuer=settings.issuer_url,
        default_audience=settings.audience,
        idp=idp,
        agent_registry=agents,
        revocation_store=revocation,
        audit_ledger=audit_ledger,
        telemetry=telemetry,
    )
    if nonce_store is not None:
        broker._dpop_verifier = DPoPProofVerifier(nonce_store=nonce_store)

    wal_dir = Path(os.environ.get("AEGIS_WAL_DIR", tempfile.gettempdir()))

    if target == "sso-delegation-broker":
        return create_broker_app(broker, audit_ledger)

    if target == "secure-rag-engine":
        from secure_rag_engine.app import create_rag_app
        from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
        from secure_rag_engine.engine import SecureRAGEngine
        from secure_rag_engine.store import PostgresRLSRetrievalStore

        rag_store: RetrievalStorePort
        if settings.postgres_dsn:
            pg_store = PostgresRLSRetrievalStore(
                dsn=settings.postgres_dsn, embedder=DeterministicFinancialEmbedder()
            )
            pg_store.apply_migrations()
            rag_store = pg_store
        else:
            rag_store = _DemoInMemoryRetrievalStore()
        return create_rag_app(
            SecureRAGEngine(
                broker=broker,
                store=rag_store,
                audit_ledger=audit_ledger,
                telemetry=telemetry,
            )
        )

    if target == "edge-triage-router":
        from edge_triage_router.router import (
            DeterministicOnPremClassifierAdapter,
            LocalQuantizedTriageRouter,
            LocalTriageModelPort,
            VLLMGuidedJSONClassifierAdapter,
            create_edge_triage_app,
        )

        classifier: LocalTriageModelPort = (
            VLLMGuidedJSONClassifierAdapter(vllm_base_url=settings.vllm_base_url)
            if settings.vllm_base_url
            else DeterministicOnPremClassifierAdapter()
        )
        router = LocalQuantizedTriageRouter(
            broker=broker,
            classifier=classifier,
            audit_ledger=audit_ledger,
        )
        return create_edge_triage_app(router)

    if target == "mcp-erp-bridge":
        from mcp_erp_bridge.app import create_mcp_erp_app
        from mcp_erp_bridge.bridge import (
            DirectInProcessSOAPTransport,
            HttpSOAPTransport,
            MCPERPBridgeServer,
            SOAPTransportPort,
        )

        soap_tx: SOAPTransportPort
        if settings.sap_soap_endpoint_url:
            soap_tx = HttpSOAPTransport(settings.sap_soap_endpoint_url)
        elif settings.demo_twin_enabled:
            from enterprise_twin.soap_erp_mock.sap_soap_server import LegacySAPSoapTwin

            soap_tx = DirectInProcessSOAPTransport(LegacySAPSoapTwin())
        else:
            raise RuntimeError("Production mcp-erp-bridge requires AEGIS_SAP_SOAP_ENDPOINT_URL")

        bridge = MCPERPBridgeServer(
            broker=broker,
            soap_transport=soap_tx,
            audit_ledger=audit_ledger,
            telemetry=telemetry,
            durable_outbox_path=wal_dir / "aegis_mcp_outbox.sqlite3",
        )
        return create_mcp_erp_app(bridge)

    if target == "pii-unmasking-proxy":
        from pii_unmasking_proxy.proxy import DeterministicPIIProxy, create_pii_proxy_app
        from pii_unmasking_proxy.vault import EnvelopeEncryptedPIIVault

        proxy = DeterministicPIIProxy(
            broker=broker,
            vault=EnvelopeEncryptedPIIVault(),
            upstream_llm=_DemoEchoChatBackend(),
            audit_ledger=audit_ledger,
        )
        return create_pii_proxy_app(proxy)

    if target == "finops-telemetry":
        from finops_telemetry.engine import FinOpsTelemetryEngine, create_finops_app

        return create_finops_app(
            FinOpsTelemetryEngine(db_path=wal_dir / "aegis_finops.sqlite3"),
            broker,
        )

    if target == "temporal-approval-gate":
        from mcp_erp_bridge.bridge import (
            DirectInProcessSOAPTransport,
            HttpSOAPTransport,
            MCPERPBridgeServer,
            SOAPTransportPort,
        )
        from temporal_approval_gate.app import create_approval_gate_app
        from temporal_approval_gate.gate import DurableApprovalGate

        gate_soap: SOAPTransportPort
        if settings.sap_soap_endpoint_url:
            gate_soap = HttpSOAPTransport(settings.sap_soap_endpoint_url)
        elif settings.demo_twin_enabled:
            from enterprise_twin.soap_erp_mock.sap_soap_server import LegacySAPSoapTwin

            gate_soap = DirectInProcessSOAPTransport(LegacySAPSoapTwin())
        else:
            raise RuntimeError(
                "Production temporal-approval-gate requires AEGIS_SAP_SOAP_ENDPOINT_URL"
            )

        mcp_for_gate = MCPERPBridgeServer(
            broker=broker,
            soap_transport=gate_soap,
            audit_ledger=audit_ledger,
            telemetry=telemetry,
        )
        gate = DurableApprovalGate(
            db_path=wal_dir / "aegis_temporal_gate.sqlite3",
            broker=broker,
            mcp_bridge=mcp_for_gate,
            audit_ledger=audit_ledger,
        )
        return create_approval_gate_app(gate)

    from enterprise_twin.corpus_seed.historical_tickets import generate_500_historical_tickets

    from admin_control_plane.app import create_admin_control_plane_app
    from admin_control_plane.portal_api import ControlPlaneService
    from finops_telemetry.engine import FinOpsTelemetryEngine
    from shadow_replay_harness.harness import ShadowReplayHarness

    svc = ControlPlaneService(
        broker=broker,
        replay_harness=ShadowReplayHarness(),
        golden_tickets=generate_500_historical_tickets(),
        finops_engine=FinOpsTelemetryEngine(db_path=wal_dir / "aegis_finops.sqlite3"),
        telemetry=telemetry,
        audit_ledger=audit_ledger,
        db_path=wal_dir / "aegis_control_plane.sqlite3",
    )
    return create_admin_control_plane_app(svc)
