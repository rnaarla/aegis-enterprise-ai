"""Integration & SSRF/DNS-rebinding verification for reversible SQL migrations & egress guard."""

from __future__ import annotations

import psycopg
import pytest

from aegis_core.egress_guard import OutboundEgressBlockedError, validate_outbound_url
from aegis_core.models import (
    ActorClaim,
    ClearanceLevel,
    DelegatedTokenClaims,
    DocumentChunk,
    DocumentClassification,
    ReBACTuple,
)
from mcp_erp_bridge.rest_oracle_browser import LegacyRESTBridgeAdapter
from mcp_erp_bridge.soap_client import HttpSOAPTransport
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.store import PostgresRLSRetrievalStore
from sso_delegation_broker.oidc_provider import (
    RemoteOIDCJWKSIdentityProvider,
    RemoteOIDCVerificationError,
)

pytestmark = pytest.mark.integration


def test_outbound_ssrf_cloud_metadata_dns_rebinding_and_adapter_guards() -> None:
    """Verify SSRF, AWS/GCP/Alibaba metadata, credentials, allowlist & DNS-rebinding blocks."""
    assert validate_outbound_url("https://idp.partner.internal/jwks.json") == (
        "https://idp.partner.internal/jwks.json"
    )
    assert validate_outbound_url("http://127.0.0.1:8081/jwks.json", allow_loopback=True) == (
        "http://127.0.0.1:8081/jwks.json"
    )

    blocked_urls = [
        "",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_FLUSHALL",
        "https://admin:secret@idp.partner.internal/jwks",
        "https:///missing-host",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://sub.metadata.google.internal/v1/",
        "http://0.0.0.0:8080/admin",
        "http://127.0.0.1:8080/v1/ops/drain",
        "http://localhost:8080/v1/ops/drain",
    ]
    for bad_url in blocked_urls:
        with pytest.raises(OutboundEgressBlockedError):
            validate_outbound_url(bad_url, allow_loopback=False)

    # Tenant allowlist enforcement
    with pytest.raises(OutboundEgressBlockedError, match="allowlist"):
        validate_outbound_url(
            "https://untrusted-erp.external.io/soap",
            allowed_hosts={"sap.meridian.fin"},
        )
    assert validate_outbound_url(
        "https://sap.meridian.fin/soap",
        allowed_hosts={"sap.meridian.fin"},
    ) == "https://sap.meridian.fin/soap"

    # DNS-rebinding defense (hostname resolving to 169.254.169.254 or 127.0.0.1)
    with pytest.raises(OutboundEgressBlockedError, match=r"169\.254\.169\.254"):
        validate_outbound_url(
            "https://rebind.attacker.example/api",
            dns_resolver=lambda _h: ["169.254.169.254"],
        )
    with pytest.raises(OutboundEgressBlockedError, match="zero records"):
        validate_outbound_url(
            "https://empty.attacker.example/api",
            dns_resolver=lambda _h: [],
        )
    assert validate_outbound_url(
        "https://valid.partner.example/api",
        dns_resolver=lambda _h: ["93.184.216.34"],
    ) == "https://valid.partner.example/api"

    # Adapter-level enforcement across OIDC, SOAP, and OpenAPI REST
    oidc_ssrf = RemoteOIDCJWKSIdentityProvider(
        issuer="https://evil.idp",
        audience="aegis-sso-broker",
        jwks_url="http://169.254.169.254/latest/meta-data/",
    )
    with pytest.raises(RemoteOIDCVerificationError, match="SSRF"):
        oidc_ssrf._refresh_jwks()

    soap_ssrf = HttpSOAPTransport("http://169.254.169.254/sap/bc/srt/rfc")
    with pytest.raises(OutboundEgressBlockedError):
        soap_ssrf.post_envelope(b"<Envelope/>")

    rest_ssrf = LegacyRESTBridgeAdapter(
        base_url="http://169.254.169.254",
        openapi_spec={"paths": {"/items/{item_id}": {"get": {"operationId": "get_item"}}}},
    )
    claims = DelegatedTokenClaims(
        iss="https://auth.aegis.meridian.fin",
        sub="elena.vance",
        aud=("aegis-data-plane",),
        exp=1_900_000_300,
        iat=1_900_000_000,
        nbf=1_900_000_000,
        jti="jti-ssrf-1",
        tenant_id="meridian-fin",
        email="elena@meridian.fin",
        department="CORP_DEV",
        groups=("md-ma",),
        scopes=("erp:po:create",),
        clearance=ClearanceLevel.TOP_SECRET_MA,
        po_approval_limit_usd=100_000,
        act=ActorClaim(sub="spiffe://meridian.fin/agent/mcp", client_id="mcp"),
    )
    with pytest.raises(OutboundEgressBlockedError):
        rest_ssrf.invoke(claims, "rest_get_item", {"item_id": "../../etc/passwd"})


def test_postgres_rls_reversible_up_down_up_migration_lifecycle() -> None:
    """Verify transactional UP -> ingest -> DOWN -> UP schema rollback on isolated Postgres DB."""
    from enterprise_twin.pg_ephemeral import ephemeral_postgres_cluster

    with ephemeral_postgres_cluster("aegis_mig_rollback") as dsn:
        store = PostgresRLSRetrievalStore(
            dsn=dsn, embedder=DeterministicFinancialEmbedder(dim=64)
        )
        store.apply_migrations()
        store.ingest_chunks(
            [
                DocumentChunk(
                    chunk_id="chk-mig-1",
                    document_id="doc-mig-1",
                    tenant_id="meridian-fin",
                    title="Migration Rollback Verification",
                    source_uri="s3://mig/doc1.pdf",
                    source_system="policy_kb",
                    page_or_record_ref="p1",
                    classification=DocumentClassification.INTERNAL,
                    clearance_required=ClearanceLevel.INTERNAL,
                    content="Reversible PostgreSQL FORCE RLS migration lifecycle check.",
                    department_owner="PLATFORM",
                )
            ],
            [
                ReBACTuple(
                    tenant_id="meridian-fin",
                    object_id="doc-mig-1",
                    relation="viewer",
                    subject_type="user",
                    subject_id="elena.vance",
                )
            ],
        )

        # Safety guard: rollback refuses unless confirm_destructive=True
        with pytest.raises(PermissionError, match="confirm_destructive=True"):
            store.rollback_migrations()

        # Execute full DOWN migration and verify tables & functions are cleanly removed
        store.rollback_migrations(confirm_destructive=True)
        with psycopg.connect(dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT COUNT(*) FROM information_schema.tables
                WHERE table_schema = 'public'
                  AND table_name IN ('rag_chunks', 'rebac_tuples', 'rebac_group_hierarchy', 'audit_ledger')
                """
            )
            row = cur.fetchone()
            assert row is not None and int(row[0]) == 0

        # Re-apply UP migration cleanly and verify RLS query works again
        store.apply_migrations()
        claims = DelegatedTokenClaims(
            iss="https://auth.aegis.meridian.fin",
            sub="elena.vance",
            aud=("aegis-data-plane",),
            exp=1_900_000_300,
            iat=1_900_000_000,
            nbf=1_900_000_000,
            jti="jti-mig-1",
            tenant_id="meridian-fin",
            email="elena@meridian.fin",
            department="CORP_DEV",
            groups=(),
            scopes=("rag:read",),
            clearance=ClearanceLevel.INTERNAL,
            po_approval_limit_usd=0,
            act=ActorClaim(sub="spiffe://meridian.fin/agent/rag", client_id="rag"),
        )
        results, db_role, rls_forced = store.retrieve_authorized(claims, "migration", 5)
        assert results == []
        assert db_role == "aegis_app_runtime"
        assert rls_forced is True
        store._pool.close()
