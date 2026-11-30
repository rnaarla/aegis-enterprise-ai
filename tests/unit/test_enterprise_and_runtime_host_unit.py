"""Behavioral unit tests for Open-Core Edition Gating, Enterprise V3 modules & Runtime Host.

Covers:
1. `aegis_core.edition` (`EnterpriseLicenseVerifier` & `mint_enterprise_entitlement_jwt`)
2. `aegis_enterprise.graph_rag` (`EnterpriseGraphRAGEngine`) with pure in-memory port doubles
3. `aegis_enterprise.automated_runbooks` (`AutomatedRunbookExecutor`) with pure in-memory port doubles
4. `runtime_host.bootstrap` (`create_service_app_from_env`) across all 8 canonical services + fail-fast guards
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from aegis_core.audit import GENESIS_PREV_HASH, compute_audit_entry_hash, verify_records_chain
from aegis_core.crypto import SigningKeyPair, TokenVerificationError
from aegis_core.edition import (
    EditionTier,
    EnterpriseLicenseRequiredError,
    EnterpriseLicenseVerifier,
    mint_enterprise_entitlement_jwt,
)
from aegis_core.models import (
    ActorClaim,
    AgentManifest,
    AuditEventType,
    AuditRecord,
    ClearanceLevel,
    DelegatedTokenClaims,
    DocumentChunk,
    DocumentClassification,
    HumanPrincipal,
    ReBACTuple,
    ScoredChunk,
    TokenExchangeRequest,
    TokenExchangeResponse,
)
from aegis_core.ports import (
    AgentRegistryPort,
    AuditLedgerPort,
    DelegationPolicyError,
    IdentityProviderPort,
    KeyRotatorPort,
    RetrievalStorePort,
    RevocationStorePort,
    TokenVerifierPort,
)
from aegis_core.settings import AegisServiceSettings
from aegis_enterprise.automated_runbooks import AutomatedRunbookExecutor
from aegis_enterprise.graph_rag import EnterpriseGraphRAGEngine, KnowledgeGraphEdge
from runtime_host.bootstrap import (
    _DemoEchoChatBackend,
    _DemoInMemoryRetrievalStore,
    create_service_app_from_env,
)

pytestmark = pytest.mark.unit

ALL_8_CANONICAL_SERVICES: tuple[str, ...] = (
    "sso-delegation-broker",
    "secure-rag-engine",
    "mcp-erp-bridge",
    "pii-unmasking-proxy",
    "temporal-approval-gate",
    "edge-triage-router",
    "finops-telemetry",
    "admin-control-plane",
)


# ---------------------------------------------------------------------------
# Pure In-Memory Hexagonal Port Doubles (Zero PostgreSQL / Network Daemons)
# ---------------------------------------------------------------------------


def _build_claims(
    *,
    tenant_id: str = "meridian-fin",
    sub: str = "elena.vance",
    agent_id: str = "meridian-ma-copilot",
    scopes: tuple[str, ...] = ("rag:read", "admin:control_plane"),
    clearance: ClearanceLevel = ClearanceLevel.TOP_SECRET_MA,
    jti: str = "jti-unit-001",
) -> DelegatedTokenClaims:
    now = 1_750_000_000
    return DelegatedTokenClaims(
        iss="https://auth.aegis.meridian.fin",
        sub=sub,
        aud=("aegis-data-plane",),
        exp=now + 300,
        iat=now,
        nbf=now,
        jti=jti,
        tenant_id=tenant_id,
        email=f"{sub}@meridian.fin",
        department="CORP_DEV_MA",
        groups=("deal-chronos", "all-employees"),
        scopes=scopes,
        clearance=clearance,
        po_approval_limit_usd=250_000,
        act=ActorClaim(
            sub=f"spiffe://meridian.fin/agent/{agent_id}",
            client_id=agent_id,
        ),
    )


class _InMemoryAuditLedgerDouble:
    """Pure in-memory `AuditLedgerPort` test double with toggleable chain integrity."""

    def __init__(self, *, force_integrity_failure: bool = False) -> None:
        self._records: list[AuditRecord] = []
        self._force_integrity_failure = force_integrity_failure

    def append(
        self,
        *,
        tenant_id: str,
        event_type: AuditEventType,
        human_subject: str,
        actor_id: str,
        jti: str | None,
        decision: Literal["ALLOW", "DENY", "REVOKE"],
        detail: dict[str, str | int | float | bool | list[str]],
    ) -> AuditRecord:
        tenant_recs = [r for r in self._records if r.tenant_id == tenant_id]
        seq = len(tenant_recs) + 1
        prev_hash = tenant_recs[-1].entry_hash if tenant_recs else GENESIS_PREV_HASH
        now = datetime.now(tz=UTC)
        entry_hash = compute_audit_entry_hash(
            sequence_id=seq,
            occurred_at_iso=now.isoformat(),
            tenant_id=tenant_id,
            event_type=event_type,
            human_subject=human_subject,
            actor_id=actor_id,
            jti=jti,
            decision=decision,
            detail=detail,
            prev_hash=prev_hash,
        )
        rec = AuditRecord(
            sequence_id=seq,
            occurred_at=now,
            tenant_id=tenant_id,
            event_type=event_type,
            human_subject=human_subject,
            actor_id=actor_id,
            jti=jti,
            decision=decision,
            detail=detail,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._records.append(rec)
        return rec

    def verify_integrity(self) -> tuple[bool, str]:
        if self._force_integrity_failure:
            return False, "Simulated audit hash-chain tamper detected"
        return verify_records_chain(self._records)

    def list_records(self) -> list[AuditRecord]:
        return list(self._records)


class _InMemoryRevocationStoreDouble:
    """Pure in-memory `RevocationStorePort` double tracking active JTIs by subject and agent."""

    def __init__(self) -> None:
        self._issued: dict[str, tuple[str, str, int]] = {}
        self._revoked_jti: dict[str, str] = {}
        self._revoked_subjects: dict[str, str] = {}
        self._revoked_agents: dict[str, str] = {}

    def register_issued_token(
        self,
        jti: str,
        human_subject: str,
        agent_id: str,
        exp_epoch: int,
    ) -> None:
        self._issued[jti] = (human_subject, agent_id, exp_epoch)

    def revoke_jti(self, jti: str, exp_epoch: int, reason: str) -> None:
        _ = exp_epoch
        self._revoked_jti[jti] = reason

    def revoke_all_for_subject(self, human_subject: str, reason: str) -> int:
        self._revoked_subjects[human_subject] = reason
        matched = [j for j, (sub, _, _) in self._issued.items() if sub == human_subject]
        for jti in matched:
            self._revoked_jti[jti] = reason
        return len(matched)

    def revoke_all_for_agent(self, agent_id: str, reason: str) -> int:
        self._revoked_agents[agent_id] = reason
        matched = [j for j, (_, aid, _) in self._issued.items() if aid == agent_id]
        for jti in matched:
            self._revoked_jti[jti] = reason
        return len(matched)

    def is_revoked(self, jti: str, human_subject: str, agent_id: str) -> tuple[bool, str | None]:
        if jti in self._revoked_jti:
            return True, self._revoked_jti[jti]
        if human_subject in self._revoked_subjects:
            return True, self._revoked_subjects[human_subject]
        if agent_id in self._revoked_agents:
            return True, self._revoked_agents[agent_id]
        return False, None


class _InMemoryTokenVerifierAndKeyRotatorDouble:
    """Pure in-memory double implementing both `TokenVerifierPort` and `KeyRotatorPort`."""

    def __init__(
        self,
        *,
        tokens: dict[str, DelegatedTokenClaims],
        revocation_store: RevocationStorePort,
        drop_grace_keys_on_rotate: bool = False,
    ) -> None:
        self._tokens = dict(tokens)
        self._revocation = revocation_store
        self._drop_grace_keys = drop_grace_keys_on_rotate
        self._kids: list[str] = ["kid-gen-001"]
        self._seq = 1

    def verify_and_check_revocation(
        self,
        token: str,
        *,
        required_scope: str | None = None,
        dpop_proof_jwt: str | None = None,
        expected_htm: str | None = None,
        expected_htu: str | None = None,
        presented_mtls_x5t_s256: str | None = None,
        now_epoch: int | None = None,
    ) -> DelegatedTokenClaims:
        _ = (dpop_proof_jwt, expected_htm, expected_htu, presented_mtls_x5t_s256, now_epoch)
        claims = self._tokens.get(token)
        if claims is None:
            raise TokenVerificationError("Unknown bearer token")
        revoked, reason = self._revocation.is_revoked(
            claims.jti, claims.sub, claims.act.client_id
        )
        if revoked:
            raise TokenVerificationError(f"Token revoked: {reason}")
        if required_scope and required_scope not in claims.scopes:
            raise DelegationPolicyError(
                "insufficient_scope",
                f"Missing required delegated scope: {required_scope}",
                status_code=403,
            )
        return claims

    def exchange_token(
        self,
        req: TokenExchangeRequest,
        *,
        dpop_proof_jwt: str | None = None,
        http_method: str = "POST",
        http_url: str = "https://auth.aegis.meridian.fin/v1/oauth/token",
        now_epoch: int | None = None,
    ) -> TokenExchangeResponse:
        _ = (dpop_proof_jwt, http_method, http_url, now_epoch)
        return TokenExchangeResponse(
            access_token="stub-access-token",
            expires_in=req.requested_ttl_seconds,
            scope=" ".join(req.requested_scopes),
            jti="jti-stub-exchange",
            effective_clearance=ClearanceLevel.INTERNAL,
            narrowed_out_scopes=[],
            audit_entry_hash="0" * 64,
        )

    def public_jwks(self) -> dict[str, Any]:
        return {"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": k} for k in self._kids]}

    def rotate_signing_key(self, *, tenant_id: str = "system") -> str:
        _ = tenant_id
        self._seq += 1
        new_kid = f"kid-gen-{self._seq:03d}"
        if self._drop_grace_keys:
            self._kids = [new_kid]
        else:
            self._kids.insert(0, new_kid)
        return new_kid

    def killswitch_agent(self, *, tenant_id: str, agent_id: str, reason: str) -> tuple[int, str]:
        _ = tenant_id
        count = self._revocation.revoke_all_for_agent(agent_id, reason)
        return count, "0" * 64


class _InMemoryRetrievalStoreDouble:
    """Pure in-memory `RetrievalStorePort` filtering strictly by `tenant_id` and `clearance`."""

    def __init__(self, preseeded_scored: dict[str, list[ScoredChunk]] | None = None) -> None:
        self._scored_by_tenant = preseeded_scored or {}
        self.last_requested_top_k: int = 0

    def ingest_chunks(self, chunks: list[DocumentChunk], rebac_tuples: list[ReBACTuple]) -> int:
        _ = rebac_tuples
        return len(chunks)

    def retrieve_authorized(
        self,
        claims: DelegatedTokenClaims,
        query: str,
        top_k: int,
    ) -> tuple[list[ScoredChunk], str, bool]:
        _ = query
        self.last_requested_top_k = top_k
        candidates = self._scored_by_tenant.get(claims.tenant_id, [])
        visible = [
            c for c in candidates if c.classification.to_clearance() <= claims.clearance
        ]
        return visible[:top_k], "aegis_app_runtime", True


def _scored_chunk(
    chunk_id: str,
    document_id: str,
    *,
    classification: DocumentClassification = DocumentClassification.CONFIDENTIAL,
    rrf_score: float = 0.032,
    rerank_score: float | None = None,
    content: str = "Authorized M&A escrow telemetry evidence.",
) -> ScoredChunk:
    return ScoredChunk(
        chunk_id=chunk_id,
        document_id=document_id,
        title=f"Title {document_id}",
        source_uri=f"s3://meridian/{document_id}.pdf",
        source_system="sharepoint_ma",
        page_or_record_ref="p.1",
        classification=classification,
        content=content,
        dense_score=0.88,
        lexical_score=0.45,
        rrf_score=rrf_score,
        rerank_score=rerank_score,
        department_owner="CORP_DEV_MA",
    )


# ---------------------------------------------------------------------------
# 1. EnterpriseLicenseVerifier & mint_enterprise_entitlement_jwt Unit Tests
# ---------------------------------------------------------------------------


def test_edition_community_fallback_and_valid_es256_rs256_entitlements() -> None:
    """Verify Community fallback, valid ES256/RS256 Enterprise tokens, and wildcard feature."""
    with pytest.raises(ValueError, match="At least one licensed feature"):
        mint_enterprise_entitlement_jwt(
            vendor_signing_key=SigningKeyPair.generate_es256(),
            tenant_id="meridian-fin",
            features=[],
        )

    # Community fallback when no vendor public JWK is configured
    community_verifier = EnterpriseLicenseVerifier(vendor_public_jwk=None)
    assert community_verifier.tier == EditionTier.COMMUNITY

    es_key = SigningKeyPair.generate_es256()
    ent_jwt = mint_enterprise_entitlement_jwt(
        vendor_signing_key=es_key,
        tenant_id="meridian-fin",
        features=["graph_rag", "automated_runbooks", "graph_rag"],
        max_nodes=64,
        ttl_days=30,
        now_epoch=1_750_000_000,
    )
    with pytest.raises(EnterpriseLicenseRequiredError) as community_exc:
        community_verifier.require_feature(
            ent_jwt,
            feature="graph_rag",
            tenant_id="meridian-fin",
            now_epoch=1_750_000_100,
        )
    assert community_exc.value.status_code == 402
    assert community_exc.value.feature == "graph_rag"

    # Enterprise verifier rejects None / empty token with 402
    es_verifier = EnterpriseLicenseVerifier(vendor_public_jwk=es_key.public_jwk)
    assert es_verifier.tier == EditionTier.ENTERPRISE
    with pytest.raises(EnterpriseLicenseRequiredError) as missing_tok_exc:
        es_verifier.require_feature(None, feature="graph_rag", tenant_id="meridian-fin")
    assert missing_tok_exc.value.status_code == 402

    # Valid ES256 entitlement claims verification (deduplicated & sorted features)
    claims = es_verifier.require_feature(
        ent_jwt,
        feature="graph_rag",
        tenant_id="meridian-fin",
        now_epoch=1_750_000_100,
    )
    assert claims.tenant_id == "meridian-fin"
    assert claims.edition == "enterprise"
    assert claims.features == ("automated_runbooks", "graph_rag")
    assert claims.max_nodes == 64
    assert claims.exp == 1_750_000_000 + (30 * 86_400)

    # Valid RS256 entitlement with wildcard feature `*`
    rs_key = SigningKeyPair.generate_rs256()
    rs_verifier = EnterpriseLicenseVerifier(vendor_public_jwk=rs_key.public_jwk)
    wildcard_jwt = mint_enterprise_entitlement_jwt(
        vendor_signing_key=rs_key,
        tenant_id="meridian-fin",
        features=["*"],
        now_epoch=1_750_000_000,
    )
    wildcard_claims = rs_verifier.require_feature(
        wildcard_jwt,
        feature="any_future_enterprise_capability",
        tenant_id="meridian-fin",
        now_epoch=1_750_000_050,
    )
    assert wildcard_claims.features == ("*",)


def test_edition_expired_missing_feature_wrong_tenant_and_tampered_signature() -> None:
    """Verify rejection on expired/future nbf, missing feature, tenant mismatch, and tampering."""
    vendor_key = SigningKeyPair.generate_es256()
    rogue_key = SigningKeyPair.generate_es256()
    verifier = EnterpriseLicenseVerifier(vendor_public_jwk=vendor_key.public_jwk)

    base_epoch = 1_750_000_000
    token = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="meridian-fin",
        features=["graph_rag"],
        ttl_days=10,
        now_epoch=base_epoch,
    )

    # 1. Expired entitlement (now >= exp)
    with pytest.raises(EnterpriseLicenseRequiredError, match="expired or is not yet valid") as exp_exc:
        verifier.require_feature(
            token,
            feature="graph_rag",
            tenant_id="meridian-fin",
            now_epoch=base_epoch + (10 * 86_400),
        )
    assert exp_exc.value.status_code == 402

    # 2. Not-yet-valid entitlement (now < nbf - 60)
    with pytest.raises(EnterpriseLicenseRequiredError, match="expired or is not yet valid"):
        verifier.require_feature(
            token,
            feature="graph_rag",
            tenant_id="meridian-fin",
            now_epoch=base_epoch - 120,
        )

    # 3. Missing required feature -> 403
    with pytest.raises(EnterpriseLicenseRequiredError, match="does not include feature") as feat_exc:
        verifier.require_feature(
            token,
            feature="automated_runbooks",
            tenant_id="meridian-fin",
            now_epoch=base_epoch + 10,
        )
    assert feat_exc.value.status_code == 403
    assert feat_exc.value.feature == "automated_runbooks"

    # 4. Cross-tenant license replay -> 403
    with pytest.raises(EnterpriseLicenseRequiredError, match="bound to tenant") as tenant_exc:
        verifier.require_feature(
            token,
            feature="graph_rag",
            tenant_id="rival-bancorp",
            now_epoch=base_epoch + 10,
        )
    assert tenant_exc.value.status_code == 403

    # 5. Tampered payload with original signature & wrong signing key
    header_b64, _payload_b64, sig_b64 = token.split(".")
    rogue_token = mint_enterprise_entitlement_jwt(
        vendor_signing_key=rogue_key,
        tenant_id="meridian-fin",
        features=["graph_rag", "automated_runbooks"],
        now_epoch=base_epoch,
    )
    _, tampered_payload_b64, _ = rogue_token.split(".")
    tampered_jwt = f"{header_b64}.{tampered_payload_b64}.{sig_b64}"

    with pytest.raises(EnterpriseLicenseRequiredError, match="signature verification failed"):
        verifier.require_feature(
            tampered_jwt,
            feature="automated_runbooks",
            tenant_id="meridian-fin",
            now_epoch=base_epoch + 10,
        )
    with pytest.raises(EnterpriseLicenseRequiredError, match="signature verification failed"):
        verifier.require_feature(
            rogue_token,
            feature="graph_rag",
            tenant_id="meridian-fin",
            now_epoch=base_epoch + 10,
        )

    # 6. Malformed header & wrong `typ` header confusion defense
    with pytest.raises(EnterpriseLicenseRequiredError, match="Malformed Enterprise license header"):
        verifier.require_feature(
            "%%%not-a-jwt%%%",
            feature="graph_rag",
            tenant_id="meridian-fin",
        )

    wrong_typ_jwt = jwt.encode(
        payload={
            "iss": "https://licensing.aegis-ai.io",
            "tenant_id": "meridian-fin",
            "edition": "enterprise",
            "features": ["graph_rag"],
            "max_nodes": 8,
            "iat": base_epoch,
            "exp": base_epoch + 3600,
            "jti": "lic-wrong-typ",
        },
        key=vendor_key.private_pem,
        algorithm="ES256",
        headers={"typ": "at+jwt", "kid": vendor_key.kid},
    )
    with pytest.raises(EnterpriseLicenseRequiredError, match="aegis-entitlement\\+jwt"):
        verifier.require_feature(
            wrong_typ_jwt,
            feature="graph_rag",
            tenant_id="meridian-fin",
            now_epoch=base_epoch + 5,
        )


# ---------------------------------------------------------------------------
# 2. EnterpriseGraphRAGEngine Behavioral Unit Tests (Pure In-Memory Doubles)
# ---------------------------------------------------------------------------


def test_graph_rag_multihop_bfs_4_hop_cap_and_unauthorized_edge_pruning() -> None:
    """Verify <=4-hop BFS traversal, cycle termination, and cross-document/tenant edge pruning."""
    for bad_hops in (0, 5):
        with pytest.raises(ValueError, match="max_hops must be between 1 and 4"):
            EnterpriseGraphRAGEngine(
                license_verifier=EnterpriseLicenseVerifier(),
                broker=_InMemoryTokenVerifierAndKeyRotatorDouble(
                    tokens={}, revocation_store=_InMemoryRevocationStoreDouble()
                ),
                retrieval_store=_InMemoryRetrievalStoreDouble(),
                audit_ledger=_InMemoryAuditLedgerDouble(),
                max_hops=bad_hops,
            )

    vendor_key = SigningKeyPair.generate_es256()
    license_verifier = EnterpriseLicenseVerifier(vendor_public_jwk=vendor_key.public_jwk)
    license_jwt = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="meridian-fin",
        features=["graph_rag"],
    )

    analyst_claims = _build_claims(
        tenant_id="meridian-fin",
        sub="marcus.chen",
        scopes=("rag:read",),
        clearance=ClearanceLevel.CONFIDENTIAL,
    )
    revocation = _InMemoryRevocationStoreDouble()
    broker = _InMemoryTokenVerifierAndKeyRotatorDouble(
        tokens={"tok-analyst": analyst_claims},
        revocation_store=revocation,
    )
    # Seed doc-1..doc-4 as CONFIDENTIAL (authorized) and doc-secret-ma as TOP_SECRET_MA (filtered out!)
    store = _InMemoryRetrievalStoreDouble(
        preseeded_scored={
            "meridian-fin": [
                _scored_chunk("c-1", "doc-1", classification=DocumentClassification.CONFIDENTIAL, rrf_score=0.041),
                _scored_chunk("c-2", "doc-2", classification=DocumentClassification.CONFIDENTIAL, rrf_score=0.038),
                _scored_chunk("c-3", "doc-3", classification=DocumentClassification.CONFIDENTIAL, rrf_score=0.035),
                _scored_chunk("c-4", "doc-4", classification=DocumentClassification.CONFIDENTIAL, rrf_score=0.031),
                _scored_chunk(
                    "c-mnpi",
                    "doc-secret-ma",
                    classification=DocumentClassification.TOP_SECRET_MA,
                    rrf_score=0.099,
                ),
            ]
        }
    )
    audit = _InMemoryAuditLedgerDouble()

    assert isinstance(broker, TokenVerifierPort)
    assert isinstance(store, RetrievalStorePort)
    assert isinstance(audit, AuditLedgerPort)

    engine = EnterpriseGraphRAGEngine(
        license_verifier=license_verifier,
        broker=broker,
        retrieval_store=store,
        audit_ledger=audit,
        min_evidence_score=0.02,
        max_hops=4,
    )

    indexed = engine.index_edges(
        [
            # Authorized 4-hop path: Helios -> Chronos -> LithoSub -> WaferFab -> EscrowBank
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="Helios",
                relation="acquires_supplier",
                target_entity="Chronos",
                provenance_document_id="doc-1",
            ),
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="Chronos",
                relation="owns_subsidiary",
                target_entity="LithoSub",
                provenance_document_id="doc-2",
            ),
            # Cycle edge back to seed entity (must not infinite-loop)
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="LithoSub",
                relation="supplies",
                target_entity="Helios",
                provenance_document_id="doc-2",
            ),
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="LithoSub",
                relation="operates_facility",
                target_entity="WaferFab",
                provenance_document_id="doc-3",
            ),
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="WaferFab",
                relation="settles_via",
                target_entity="EscrowBank",
                provenance_document_id="doc-4",
            ),
            # 5th hop beyond max_hops=4: MUST NOT be traversed!
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="EscrowBank",
                relation="clears_through",
                target_entity="BeyondHopFive",
                provenance_document_id="doc-4",
            ),
            # Unauthorized TOP_SECRET_MA provenance edge: MUST BE PRUNED!
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="Helios",
                relation="secret_merger_target",
                target_entity="SecretMNPITarget",
                provenance_document_id="doc-secret-ma",
            ),
            # Downstream edge from unauthorized node using an authorized doc: MUST REMAIN UNREACHABLE!
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="SecretMNPITarget",
                relation="advised_by",
                target_entity="LeakedAdvisor",
                provenance_document_id="doc-1",
            ),
            # Cross-tenant edge on colliding document_id: MUST BE PRUNED!
            KnowledgeGraphEdge(
                tenant_id="other-tenant",
                source_entity="Helios",
                relation="cross_tenant_leak",
                target_entity="ForeignEntity",
                provenance_document_id="doc-1",
            ),
        ]
    )
    assert indexed == 9

    resp = engine.query_with_graph_and_abstention(
        license_jwt=license_jwt,
        bearer_token="tok-analyst",
        query="Trace Helios supply chain and settlement relationships",
        seed_entity="helios",
        top_k=2,
    )

    assert resp.abstained is False
    assert resp.abstention_reason is None
    assert resp.max_evidence_score == pytest.approx(0.041)
    assert len(resp.authorized_chunks) == 2
    assert store.last_requested_top_k == 20

    traversed_targets = [p.target_entity for p in resp.traversed_paths]
    assert "Chronos" in traversed_targets
    assert "LithoSub" in traversed_targets
    assert "WaferFab" in traversed_targets
    assert "EscrowBank" in traversed_targets
    assert max(p.hop_depth for p in resp.traversed_paths) == 4

    # Zero-leakage & hop-ceiling assertions
    assert "BeyondHopFive" not in traversed_targets
    assert "SecretMNPITarget" not in traversed_targets
    assert "LeakedAdvisor" not in traversed_targets
    assert "ForeignEntity" not in traversed_targets
    assert {p.provenance_document_id for p in resp.traversed_paths} <= {"doc-1", "doc-2", "doc-3", "doc-4"}

    ok, _ = audit.verify_integrity()
    assert ok is True
    assert audit.list_records()[-1].detail["abstained"] is False


def test_graph_rag_calibrated_abstention_and_unlicensed_rejection() -> None:
    """Verify abstention when score < floor or zero chunks, plus unlicensed rejection."""
    vendor_key = SigningKeyPair.generate_es256()
    license_verifier = EnterpriseLicenseVerifier(vendor_public_jwk=vendor_key.public_jwk)
    valid_license = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="meridian-fin",
        features=["graph_rag"],
    )
    runbooks_only_license = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="meridian-fin",
        features=["automated_runbooks"],
    )

    claims = _build_claims(scopes=("rag:read",))
    broker = _InMemoryTokenVerifierAndKeyRotatorDouble(
        tokens={"tok-ok": claims},
        revocation_store=_InMemoryRevocationStoreDouble(),
    )
    low_score_store = _InMemoryRetrievalStoreDouble(
        preseeded_scored={
            "meridian-fin": [
                _scored_chunk("c-low", "doc-low", rrf_score=0.050, rerank_score=0.008),
            ]
        }
    )
    audit = _InMemoryAuditLedgerDouble()
    engine = EnterpriseGraphRAGEngine(
        license_verifier=license_verifier,
        broker=broker,
        retrieval_store=low_score_store,
        audit_ledger=audit,
        min_evidence_score=0.025,
        max_hops=3,
    )
    engine.index_edges(
        [
            KnowledgeGraphEdge(
                tenant_id="meridian-fin",
                source_entity="Helios",
                relation="mentions",
                target_entity="WeakNode",
                provenance_document_id="doc-low",
            )
        ]
    )

    # Unlicensed (None) & wrong-feature license must raise EnterpriseLicenseRequiredError
    with pytest.raises(EnterpriseLicenseRequiredError) as unlic_exc:
        engine.query_with_graph_and_abstention(
            license_jwt=None,
            bearer_token="tok-ok",
            query="Helios",
            seed_entity="Helios",
        )
    assert unlic_exc.value.status_code == 402

    with pytest.raises(EnterpriseLicenseRequiredError) as wrong_feat_exc:
        engine.query_with_graph_and_abstention(
            license_jwt=runbooks_only_license,
            bearer_token="tok-ok",
            query="Helios",
            seed_entity="Helios",
        )
    assert wrong_feat_exc.value.status_code == 403

    # Calibrated abstention when rerank_score (0.008) < min_evidence_score (0.025)
    low_resp = engine.query_with_graph_and_abstention(
        license_jwt=valid_license,
        bearer_token="tok-ok",
        query="Unrelated topic",
        seed_entity="Helios",
    )
    assert low_resp.abstained is True
    assert low_resp.abstention_reason == "evidence_below_threshold:0.0080<0.0250"
    assert low_resp.authorized_chunks == []
    assert low_resp.traversed_paths == []

    # Calibrated abstention when zero authorized documents exist
    empty_engine = EnterpriseGraphRAGEngine(
        license_verifier=license_verifier,
        broker=broker,
        retrieval_store=_InMemoryRetrievalStoreDouble(preseeded_scored={}),
        audit_ledger=audit,
        min_evidence_score=0.015,
    )
    empty_resp = empty_engine.query_with_graph_and_abstention(
        license_jwt=valid_license,
        bearer_token="tok-ok",
        query="Restricted deal",
        seed_entity="Helios",
    )
    assert empty_resp.abstained is True
    assert empty_resp.abstention_reason == "zero_authorized_documents"
    assert empty_resp.max_evidence_score == 0.0
    assert empty_resp.authorized_chunks == []
    assert empty_resp.traversed_paths == []


# ---------------------------------------------------------------------------
# 3. AutomatedRunbookExecutor Behavioral Unit Tests (Pure In-Memory Doubles)
# ---------------------------------------------------------------------------


def test_automated_runbooks_key_rollover_quarantine_gameday_and_unlicensed() -> None:
    """Verify RB-01 key rollover, RB-02 agent quarantine, RB-03 VPC GameDay probe, & gating."""
    vendor_key = SigningKeyPair.generate_es256()
    license_verifier = EnterpriseLicenseVerifier(vendor_public_jwk=vendor_key.public_jwk)
    valid_license = mint_enterprise_entitlement_jwt(
        vendor_signing_key=vendor_key,
        tenant_id="meridian-fin",
        features=["automated_runbooks"],
    )

    admin_claims = _build_claims(
        sub="david.kim",
        agent_id="meridian-admin-console",
        scopes=("admin:control_plane",),
        jti="jti-admin-001",
    )
    readonly_claims = _build_claims(
        sub="marcus.chen",
        agent_id="meridian-rag-bot",
        scopes=("rag:read",),
        jti="jti-rag-001",
    )

    revocation = _InMemoryRevocationStoreDouble()
    revocation.register_issued_token(
        "jti-rogue-1", "elena.vance", "meridian-rogue-agent", 1_750_000_300
    )
    revocation.register_issued_token(
        "jti-rogue-2", "david.kim", "meridian-rogue-agent", 1_750_000_300
    )
    broker = _InMemoryTokenVerifierAndKeyRotatorDouble(
        tokens={"tok-admin": admin_claims, "tok-readonly": readonly_claims},
        revocation_store=revocation,
    )
    audit = _InMemoryAuditLedgerDouble()

    assert isinstance(revocation, RevocationStorePort)
    assert isinstance(broker, KeyRotatorPort)
    assert isinstance(audit, AuditLedgerPort)

    executor = AutomatedRunbookExecutor(
        license_verifier=license_verifier,
        broker=broker,
        audit_ledger=audit,
    )

    # Unlicensed & insufficient-scope rejections across runbooks
    with pytest.raises(EnterpriseLicenseRequiredError):
        executor.execute_zero_downtime_key_rollover(license_jwt=None, bearer_token="tok-admin")
    with pytest.raises(EnterpriseLicenseRequiredError):
        executor.execute_compromised_agent_quarantine(
            license_jwt=None,
            bearer_token="tok-admin",
            target_agent_id="meridian-rogue-agent",
            incident_id="INC-001",
        )
    with pytest.raises(EnterpriseLicenseRequiredError):
        executor.execute_vpc_gameday_probes(
            license_jwt=None,
            bearer_token="tok-admin",
            protected_routes_by_service={},
        )
    with pytest.raises(DelegationPolicyError, match="admin:control_plane"):
        executor.execute_zero_downtime_key_rollover(
            license_jwt=valid_license, bearer_token="tok-readonly"
        )

    # RB-01: Zero-downtime key rollover (preserves prior grace kid + publishes new kid)
    rb1 = executor.execute_zero_downtime_key_rollover(
        license_jwt=valid_license,
        bearer_token="tok-admin",
    )
    assert rb1.runbook_id == "RB-01-ZERO-DOWNTIME-KEY-ROLLOVER"
    assert rb1.succeeded is True
    assert "kid-gen-002" in rb1.summary
    assert len(broker.public_jwks()["keys"]) == 2

    # RB-01 failure mode: rotator drops grace keys during rollover -> succeeded=False, DENY logged
    broken_broker = _InMemoryTokenVerifierAndKeyRotatorDouble(
        tokens={"tok-admin": admin_claims},
        revocation_store=revocation,
        drop_grace_keys_on_rotate=True,
    )
    rb1_fail = AutomatedRunbookExecutor(
        license_verifier=license_verifier,
        broker=broken_broker,
        audit_ledger=audit,
    ).execute_zero_downtime_key_rollover(license_jwt=valid_license, bearer_token="tok-admin")
    assert rb1_fail.succeeded is False
    assert audit.list_records()[-1].decision == "DENY"

    # RB-02: Compromised agent quarantine revokes all active tokens for target_agent_id
    rb2 = executor.execute_compromised_agent_quarantine(
        license_jwt=valid_license,
        bearer_token="tok-admin",
        target_agent_id="meridian-rogue-agent",
        incident_id="INC-2026-777",
    )
    assert rb2.runbook_id == "RB-02-AGENT-QUARANTINE"
    assert rb2.succeeded is True
    assert "2 active tokens revoked" in rb2.summary
    is_rev, rev_reason = revocation.is_revoked(
        "jti-rogue-1", "elena.vance", "meridian-rogue-agent"
    )
    assert is_rev is True
    assert rev_reason == "automated_runbook_quarantine:INC-2026-777"

    # RB-02 failure mode: audit chain integrity check fails -> succeeded=False
    tampered_audit = _InMemoryAuditLedgerDouble(force_integrity_failure=True)
    rb2_tampered = AutomatedRunbookExecutor(
        license_verifier=license_verifier,
        broker=broker,
        audit_ledger=tampered_audit,
    ).execute_compromised_agent_quarantine(
        license_jwt=valid_license,
        bearer_token="tok-admin",
        target_agent_id="meridian-rogue-agent",
        incident_id="INC-2026-778",
    )
    assert rb2_tampered.succeeded is False
    assert tampered_audit.list_records()[-1].detail["audit_chain_intact"] is False

    # RB-03: Live VPC GameDay probe (passing & failing endpoint invariants via MockTransport)
    def _healthy_svc(req: httpx.Request) -> httpx.Response:
        if req.url.path in ("/healthz", "/readyz"):
            return httpx.Response(200, json={"status": "ok"})
        if req.url.path == "/metrics":
            return httpx.Response(200, text="aegis_http_requests_total 42\n")
        return httpx.Response(401, json={"error": "missing_bearer_token"})

    def _misconfigured_svc(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if req.url.path == "/readyz":
            return httpx.Response(503, json={"status": "not_ready"})
        if req.url.path == "/metrics":
            return httpx.Response(200, text="unrelated_metric 1\n")
        # Broken auth guard returning 200 on unauthenticated probe!
        return httpx.Response(200, json={"leaked": True})

    healthy_cli = httpx.Client(
        transport=httpx.MockTransport(_healthy_svc), base_url="http://rag.enclave"
    )
    broken_cli = httpx.Client(
        transport=httpx.MockTransport(_misconfigured_svc), base_url="http://mcp.enclave"
    )

    rb3_pass = executor.execute_vpc_gameday_probes(
        license_jwt=valid_license,
        bearer_token="tok-admin",
        protected_routes_by_service={
            "secure-rag-engine": (healthy_cli, "POST", "/v1/retrieve"),
        },
    )
    assert rb3_pass.all_invariants_passed is True
    assert len(rb3_pass.outcomes) == 1
    assert rb3_pass.outcomes[0].unauth_rejected_401 is True

    rb3_fail = executor.execute_vpc_gameday_probes(
        license_jwt=valid_license,
        bearer_token="tok-admin",
        protected_routes_by_service={
            "secure-rag-engine": (healthy_cli, "POST", "/v1/retrieve"),
            "mcp-erp-bridge": (broken_cli, "POST", "/v1/mcp"),
        },
    )
    assert rb3_fail.all_invariants_passed is False
    mcp_outcome = next(o for o in rb3_fail.outcomes if o.service_name == "mcp-erp-bridge")
    assert mcp_outcome.healthz_ok is True
    assert mcp_outcome.readyz_ok is False
    assert mcp_outcome.metrics_exposed is False
    assert mcp_outcome.unauth_rejected_401 is False
    assert audit.list_records()[-1].decision == "DENY"


# ---------------------------------------------------------------------------
# 4. runtime_host.bootstrap.create_service_app_from_env Behavioral Unit Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("service_name", ALL_8_CANONICAL_SERVICES)
def test_runtime_host_boots_all_8_canonical_services_in_demo_mode(
    service_name: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Boot each of the 8 canonical services in demo_twin_enabled=True mode and probe health/ready."""
    monkeypatch.setenv("AEGIS_WAL_DIR", str(tmp_path))
    settings = AegisServiceSettings(
        demo_twin_enabled=True,
        postgres_dsn=None,
        redis_url=None,
        vllm_base_url=None,
        sap_soap_endpoint_url=None,
    )
    app = create_service_app_from_env(service_name, settings_override=settings)
    with TestClient(app) as client:
        hz = client.get("/healthz")
        rz = client.get("/readyz")
        assert hz.status_code == 200
        assert hz.json()["status"] == "ok"
        assert hz.json()["service"] == service_name
        assert rz.status_code == 200
        assert rz.json()["status"] == "ready"
        assert rz.json()["service"] == service_name


def test_runtime_host_demo_helpers_and_production_fail_fast_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify fail-fast RuntimeError / ValueError guards when demo_twin_enabled=False or bad name."""
    monkeypatch.setenv("AEGIS_WAL_DIR", str(tmp_path))

    # Exercise in-memory demo adapters used when PG/vLLM are omitted in demo mode
    demo_store = _DemoInMemoryRetrievalStore()
    assert demo_store.ingest_chunks([], []) == 0
    chunks, role, rls = demo_store.retrieve_authorized(_build_claims(), "query", 5)
    assert (chunks, role, rls) == ([], "aegis_demo_memory", True)

    demo_llm = _DemoEchoChatBackend()
    assert demo_llm.complete([{"role": "user", "content": "ping"}], "demo") == (
        "Aegis enclave response: ping"
    )
    assert list(demo_llm.stream_complete([{"role": "user", "content": "ping"}], "demo")) == [
        "Aegis enclave response: ping"
    ]

    # 1. Unknown AEGIS_SERVICE_NAME raises ValueError (via arg and via env var)
    with pytest.raises(ValueError, match="Unknown AEGIS_SERVICE_NAME"):
        create_service_app_from_env(
            "nonexistent-microservice",
            settings_override=AegisServiceSettings(demo_twin_enabled=True),
        )

    monkeypatch.setenv("AEGIS_SERVICE_NAME", "bogus-env-target")
    with pytest.raises(ValueError, match="Unknown AEGIS_SERVICE_NAME"):
        create_service_app_from_env(
            None,
            settings_override=AegisServiceSettings(demo_twin_enabled=True),
        )
    monkeypatch.delenv("AEGIS_SERVICE_NAME", raising=False)

    # 2. Production mode without postgres_dsn fails fast with RuntimeError
    with pytest.raises(RuntimeError, match="AEGIS_POSTGRES_DSN"):
        create_service_app_from_env(
            "sso-delegation-broker",
            settings_override=AegisServiceSettings(
                demo_twin_enabled=False,
                postgres_dsn=None,
                redis_url="redis://localhost:6379/0",
            ),
        )

    # 3. Production mode without redis_url (and without redis_client_override) fails fast
    with pytest.raises(RuntimeError, match="AEGIS_REDIS_URL"):
        create_service_app_from_env(
            "sso-delegation-broker",
            settings_override=AegisServiceSettings(
                demo_twin_enabled=False,
                postgres_dsn="postgresql://unused-lazy-pool/aegis",
                redis_url=None,
            ),
        )

    # 4. Production mode with redis_client_override but missing upstream OIDC settings fails fast
    with pytest.raises(RuntimeError, match="AEGIS_UPSTREAM_OIDC_ISSUER"):
        create_service_app_from_env(
            "sso-delegation-broker",
            settings_override=AegisServiceSettings(
                demo_twin_enabled=False,
                postgres_dsn="postgresql://unused-lazy-pool/aegis",
                redis_url=None,
                upstream_oidc_issuer=None,
                upstream_oidc_jwks_url=None,
            ),
            redis_client_override=object(),
        )

    # 5. Production lazy IoC wiring + missing AEGIS_SAP_SOAP_ENDPOINT_URL fail-fast guards
    class _StubIdP:
        def verify_subject_token(
            self,
            subject_token: str,
            token_type: Literal[
                "urn:ietf:params:oauth:token-type:access_token",
                "urn:ietf:params:oauth:token-type:id_token",
                "urn:ietf:params:oauth:token-type:saml2",
            ],
        ) -> HumanPrincipal:
            raise NotImplementedError

    class _StubRegistry:
        def get_agent(self, agent_id: str) -> AgentManifest | None:
            _ = agent_id
            return None

    stub_idp = _StubIdP()
    stub_agents = _StubRegistry()
    assert isinstance(stub_idp, IdentityProviderPort)
    assert isinstance(stub_agents, AgentRegistryPort)

    for sap_dependent_svc in ("mcp-erp-bridge", "temporal-approval-gate"):
        with pytest.raises(RuntimeError, match="AEGIS_SAP_SOAP_ENDPOINT_URL"):
            create_service_app_from_env(
                sap_dependent_svc,
                settings_override=AegisServiceSettings(
                    demo_twin_enabled=False,
                    postgres_dsn="postgresql://unused-lazy-pool/aegis",
                    sap_soap_endpoint_url=None,
                ),
                redis_client_override=object(),
                idp_override=stub_idp,
                agent_registry_override=stub_agents,
            )
        wired_app = create_service_app_from_env(
            sap_dependent_svc,
            settings_override=AegisServiceSettings(
                demo_twin_enabled=False,
                postgres_dsn="postgresql://unused-lazy-pool/aegis",
                sap_soap_endpoint_url="https://sap-ecc.internal/soap",
            ),
            redis_client_override=object(),
            idp_override=stub_idp,
            agent_registry_override=stub_agents,
        )
        assert TestClient(wired_app).get("/healthz").status_code == 200

    # 6. Production OIDC JWKS + demo redis_client_override lazy IoC wiring
    prod_broker_app = create_service_app_from_env(
        "sso-delegation-broker",
        settings_override=AegisServiceSettings(
            demo_twin_enabled=False,
            postgres_dsn="postgresql://unused-lazy-pool/aegis",
            upstream_oidc_issuer="https://idp.partner.internal",
            upstream_oidc_jwks_url="https://idp.partner.internal/jwks.json",
        ),
        redis_client_override=object(),
    )
    assert TestClient(prod_broker_app).get("/healthz").status_code == 200

    demo_redis_app = create_service_app_from_env(
        "sso-delegation-broker",
        settings_override=AegisServiceSettings(demo_twin_enabled=True),
        redis_client_override=object(),
    )
    assert TestClient(demo_redis_app).get("/healthz").status_code == 200


def test_cluster_pem_jwks_drain_and_prod_runtime_zero_twin_hardening(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify cluster PEM loading, remote JWKS refresh, drain auth guard & zero-twin prod boot."""
    import asyncio
    import io
    import json

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from aegis_core.crypto import JWKSVerifier, mint_delegated_jwt

    monkeypatch.setenv("AEGIS_WAL_DIR", str(tmp_path))

    # 1. SigningKeyPair.from_private_pem round-trips ES256 & RS256 deterministically
    es_orig = SigningKeyPair.generate_es256()
    es_reloaded = SigningKeyPair.from_private_pem(es_orig.private_pem)
    assert es_reloaded.kid == es_orig.kid
    assert es_reloaded.algorithm == "ES256"
    assert es_reloaded.public_jwk == es_orig.public_jwk

    rs_orig = SigningKeyPair.generate_rs256()
    rs_reloaded = SigningKeyPair.from_private_pem(rs_orig.private_pem)
    assert rs_reloaded.kid == rs_orig.kid
    assert rs_reloaded.algorithm == "RS256"
    assert rs_reloaded.public_jwk == rs_orig.public_jwk

    ed_pem = ed25519.Ed25519PrivateKey.generate().private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with pytest.raises(ValueError, match="Unsupported PEM private key type"):
        SigningKeyPair.from_private_pem(ed_pem)

    # 2. JWKSVerifier dynamically fetches rotated broker keys via jwks_url on unknown kid
    principal = HumanPrincipal(
        tenant_id="meridian-fin",
        subject_id="elena.vance",
        email="elena.vance@meridian.fin",
        display_name="Elena Vance",
        department="CORP_DEV_MA",
        groups=("deal-chronos",),
        scopes=("rag:read",),
        clearance=ClearanceLevel.TOP_SECRET_MA,
        po_approval_limit_usd=250_000,
        auth_method="oidc",
        upstream_session_id="sess-elena-01",
    )
    rotated_key = SigningKeyPair.generate_es256()
    minted_jwt, _, _ = mint_delegated_jwt(
        signing_key=rotated_key,
        issuer="https://auth.aegis.meridian.fin",
        audience="aegis-data-plane",
        principal=principal,
        agent_spiffe_id="spiffe://aegis.internal/agent/orchestrator-01",
        agent_client_id="agent-orchestrator-01",
        effective_scopes=("rag:read",),
        effective_clearance=ClearanceLevel.TOP_SECRET_MA,
        ttl_seconds=120,
        now_epoch=1_750_000_000,
    )

    class _FakeHTTPResp(io.BytesIO):
        def __enter__(self) -> _FakeHTTPResp:
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda _url, timeout=3.0: _FakeHTTPResp(
            json.dumps({"keys": [rotated_key.public_jwk]}).encode("utf-8")
        ),
    )
    remote_verifier = JWKSVerifier(
        issuer="https://auth.aegis.meridian.fin",
        expected_audience="aegis-data-plane",
        jwks={"keys": [es_orig.public_jwk]},
        jwks_url="http://sso-delegation-broker:8081/.well-known/jwks.json",
    )
    verified_claims = remote_verifier.verify_delegated_jwt(minted_jwt, now_epoch=1_750_000_030)
    assert verified_claims.sub == "elena.vance"

    bad_scheme_verifier = JWKSVerifier(
        issuer="https://auth.aegis.meridian.fin",
        expected_audience="aegis-data-plane",
        jwks={"keys": []},
        jwks_url="file:///etc/passwd",
    )
    with pytest.raises(TokenVerificationError, match="Unsupported JWKS URL scheme"):
        bad_scheme_verifier.verify_delegated_jwt(minted_jwt, now_epoch=1_750_000_030)

    def _fail_urlopen(_url: str, timeout: float = 3.0) -> Any:
        _ = timeout
        raise OSError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", _fail_urlopen)
    unreachable_verifier = JWKSVerifier(
        issuer="https://auth.aegis.meridian.fin",
        expected_audience="aegis-data-plane",
        jwks={"keys": []},
        jwks_url="http://sso-delegation-broker:8081/.well-known/jwks.json",
    )
    with pytest.raises(TokenVerificationError, match="Remote JWKS fetch failed"):
        unreachable_verifier.verify_delegated_jwt(minted_jwt, now_epoch=1_750_000_030)

    # 3. Prod zero-twin boot (`demo_twin_enabled=False`) + `/v1/ops/drain` lateral DoS guard
    from runtime_host.service_builders import _ProductionStaticAgentRegistry

    static_reg = _ProductionStaticAgentRegistry()
    assert static_reg.get_agent("agent-orchestrator-01") is not None
    assert static_reg.get_agent("unknown-agent") is None

    prod_settings = AegisServiceSettings(
        demo_twin_enabled=False,
        postgres_dsn="postgresql://unused-lazy-pool/aegis",
        upstream_oidc_issuer="https://idp.partner.internal",
        upstream_oidc_jwks_url="https://idp.partner.internal/jwks.json",
        broker_jwks_url="http://sso-delegation-broker:8081/.well-known/jwks.json",
        jwt_signing_private_key_pem=es_orig.private_pem.decode("utf-8"),
        pii_vault_master_kek_hex="ab" * 32,
    )

    async def _probe_remote_drain(target_app: Any) -> tuple[int, str, int, str]:
        transport = httpx.ASGITransport(app=target_app, client=("10.24.8.19", 44120))
        async with httpx.AsyncClient(transport=transport, base_url="http://pod.aegis") as ac:
            r_deny = await ac.post("/v1/ops/drain")
            r_allow = await ac.post(
                "/v1/ops/drain", headers={"Authorization": "Bearer ops-drain-token"}
            )
            return (
                r_deny.status_code,
                str(r_deny.json()["error"]),
                r_allow.status_code,
                str(r_allow.json()["status"]),
            )

    for prod_svc in ("pii-unmasking-proxy", "admin-control-plane"):
        app = create_service_app_from_env(
            prod_svc,
            settings_override=prod_settings,
            redis_client_override=object(),
        )
        deny_code, deny_err, allow_code, allow_status = asyncio.run(_probe_remote_drain(app))
        assert (deny_code, deny_err) == (403, "drain_forbidden")
        assert (allow_code, allow_status) == (200, "draining")
