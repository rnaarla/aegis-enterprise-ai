"""Multi-Tenant PostgreSQL 18 RLS Contention, Latency Percentiles & Unit-Economics Suite.

Verifies under real `ThreadPoolExecutor(max_workers=12)` contention across `240` concurrent
multi-tenant, multi-clearance operations:
1. 100% kernel-enforced tenant isolation across 4 distinct tenants (`tenant-alpha`,
   `tenant-bravo`, `tenant-charlie`, `tenant-delta`) sharing a `BoundedPostgresPool`.
2. Zero `ethical_wall_deny` leaks and zero MAC clearance leaks under connection reuse.
3. Bounded empirical `p50` / `p95` / `p99` latencies and zero leaked PostgreSQL pool slots.
4. Deterministic unit-economics attribution (`cost_per_1k_requests_usd`, token cache-hit
   ratio, FOCUS 1.0 chargeback rows, and signed prepaid drawdown invoices) via `FinOpsTelemetryEngine`.
"""

from __future__ import annotations

import json
import math
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from typing import Any, Literal

import jwt
import pytest
from enterprise_twin.idp_seed.meridian_idp import MeridianAgentRegistry
from psycopg import pq

from aegis_core.audit import PostgresAuditLedger
from aegis_core.crypto import SigningKeyPair
from aegis_core.db_pool import BoundedPostgresPool
from aegis_core.models import (
    AgentManifest,
    ClearanceLevel,
    DocumentChunk,
    DocumentClassification,
    HumanPrincipal,
    ReBACGroupHierarchyEdge,
    ReBACTuple,
    RetrievalQuery,
    TokenExchangeRequest,
)
from aegis_core.ports import IdentityProviderPort
from finops_telemetry.engine import FinOpsTelemetryEngine, GenAITelemetryEvent
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.engine import SecureRAGEngine
from secure_rag_engine.store import PostgresRLSRetrievalStore
from sso_delegation_broker.broker import SSODelegationBroker
from sso_delegation_broker.revocation import InMemoryRevocationStore

pytestmark = pytest.mark.integration

TENANTS: tuple[str, ...] = (
    "tenant-alpha",
    "tenant-bravo",
    "tenant-charlie",
    "tenant-delta",
)


class _MultiTenantOIDCProvider(IdentityProviderPort):
    """RS256 OIDC IdentityProviderPort issuing verified tokens across 4 enterprise tenants."""

    def __init__(self, principals: dict[str, HumanPrincipal]) -> None:
        self._principals = principals
        self._issuer = "https://idp.multitenant.aegis.internal"
        self._audience = "aegis-sso-broker"
        self._keypair = SigningKeyPair.generate_rs256()
        self._pub_key: Any = jwt.algorithms.RSAAlgorithm.from_jwk(
            json.dumps(self._keypair.public_jwk, separators=(",", ":"))
        )

    def mint_oidc_token(self, persona_key: str) -> str:
        p = self._principals[persona_key]
        now = int(time.time())
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "sub": p.subject_id,
            "aud": self._audience,
            "iat": now,
            "nbf": now,
            "exp": now + 1800,
            "jti": f"mt-oidc-{uuid.uuid4().hex}",
            "sid": p.upstream_session_id,
            "tenant_id": p.tenant_id,
            "email": p.email,
            "name": p.display_name,
            "department": p.department,
            "groups": list(p.groups),
            "scope": " ".join(p.scopes),
            "clearance": int(p.clearance),
            "po_approval_limit_usd": p.po_approval_limit_usd,
        }
        return jwt.encode(
            payload=payload,
            key=self._keypair.private_pem,
            algorithm="RS256",
            headers={"kid": self._keypair.kid, "typ": "JWT"},
        )

    def verify_subject_token(
        self,
        subject_token: str,
        token_type: Literal[
            "urn:ietf:params:oauth:token-type:access_token",
            "urn:ietf:params:oauth:token-type:id_token",
            "urn:ietf:params:oauth:token-type:saml2",
        ],
    ) -> HumanPrincipal:
        if token_type == "urn:ietf:params:oauth:token-type:saml2":
            raise PermissionError("OIDC token type required")
        claims: dict[str, Any] = jwt.decode(
            subject_token,
            key=self._pub_key,
            algorithms=["RS256"],
            issuer=self._issuer,
            audience=self._audience,
            options={"require": ["iss", "sub", "aud", "exp", "iat"]},
        )
        return HumanPrincipal(
            tenant_id=str(claims["tenant_id"]),
            subject_id=str(claims["sub"]),
            email=str(claims["email"]),
            display_name=str(claims["name"]),
            department=str(claims["department"]),
            groups=tuple(str(g) for g in claims["groups"]),
            scopes=tuple(s for s in str(claims["scope"]).split(" ") if s),
            clearance=ClearanceLevel(int(claims["clearance"])),
            po_approval_limit_usd=int(claims["po_approval_limit_usd"]),
            auth_method="oidc",
            upstream_session_id=str(claims["sid"]),
        )


@dataclass(frozen=True)
class _ConcurrentOpOutcome:
    op_index: int
    tenant_id: str
    persona_role: Literal["md", "walled_md", "analyst"]
    effective_clearance: ClearanceLevel
    returned_doc_ids: frozenset[str]
    returned_chunk_tenants: frozenset[str]
    max_chunk_clearance: int
    db_role: str
    rls_forced: bool
    latency_ms: float
    attributed_cost_usd: float
    uncached_input_tokens: int
    cached_input_tokens: int


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    rank = max(0, min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[rank]


def test_240_concurrent_multitenant_rls_isolation_percentiles_pool_and_unit_economics(
    pg_rls_dsn: str,
) -> None:
    """Execute 240 concurrent 4-tenant RAG + RFC 8693 + FinOps ops over 8 pooled PG18 backends."""
    # 8 pooled backends deliberately contended by 12 worker threads to stress GUC/ROLE reset
    pool = BoundedPostgresPool(pg_rls_dsn, max_connections=8, acquire_timeout_seconds=10.0)
    try:
        embedder = DeterministicFinancialEmbedder(dim=64)
        store = PostgresRLSRetrievalStore(dsn=pg_rls_dsn, embedder=embedder, pool=pool)
        store.apply_migrations()
        audit = PostgresAuditLedger(dsn=pg_rls_dsn, pool=pool)

        chunks: list[DocumentChunk] = []
        tuples: list[ReBACTuple] = []
        edges: list[ReBACGroupHierarchyEdge] = []
        principals: dict[str, HumanPrincipal] = {}
        chunk_to_tenant: dict[str, str] = {}

        shared_vocab = (
            "Project Horizon credit facility liquidity covenant EBITDA valuation "
            "nostro settlement escrow syndicate term sheet"
        )

        for tenant in TENANTS:
            edges.append(
                ReBACGroupHierarchyEdge(
                    tenant_id=tenant,
                    parent_group=f"deal-horizon-{tenant}",
                    child_type="group",
                    child_id=f"execs-{tenant}",
                )
            )
            specs: list[tuple[str, DocumentClassification, ClearanceLevel, str]] = [
                ("pub", DocumentClassification.PUBLIC, ClearanceLevel.PUBLIC, f"all-{tenant}"),
                ("int", DocumentClassification.INTERNAL, ClearanceLevel.INTERNAL, f"analysts-{tenant}"),
                (
                    "conf",
                    DocumentClassification.CONFIDENTIAL,
                    ClearanceLevel.CONFIDENTIAL,
                    f"execs-{tenant}",
                ),
                (
                    "rest",
                    DocumentClassification.RESTRICTED,
                    ClearanceLevel.RESTRICTED,
                    f"execs-{tenant}",
                ),
                (
                    "ts-horizon",
                    DocumentClassification.TOP_SECRET_MA,
                    ClearanceLevel.TOP_SECRET_MA,
                    f"deal-horizon-{tenant}",
                ),
            ]
            for tier_slug, doc_cls, clr, grant_group in specs:
                doc_id = f"doc-{tenant}-{tier_slug}"
                chk_id = f"chk-{tenant}-{tier_slug}"
                chunk_to_tenant[chk_id] = tenant
                chunks.append(
                    DocumentChunk(
                        chunk_id=chk_id,
                        document_id=doc_id,
                        tenant_id=tenant,
                        title=f"{tenant.upper()} {tier_slug.upper()} Horizon Brief",
                        source_uri=f"aegis://{tenant}/{doc_id}.pdf",
                        source_system="sharepoint_ma",
                        page_or_record_ref="p.1",
                        classification=doc_cls,
                        clearance_required=clr,
                        content=f"Tenant {tenant} confidential {tier_slug} {shared_vocab}",
                        department_owner="CORP_DEV",
                    )
                )
                tuples.append(
                    ReBACTuple(
                        tenant_id=tenant,
                        object_id=doc_id,
                        relation="viewer",
                        subject_type="group",
                        subject_id=grant_group,
                    )
                )

            # Grant `execs-{tenant}` visibility on `int` as well, and place an explicit
            # `ethical_wall_deny` on `doc-{tenant}-ts-horizon` for `walled.{tenant}`
            tuples.append(
                ReBACTuple(
                    tenant_id=tenant,
                    object_id=f"doc-{tenant}-int",
                    relation="viewer",
                    subject_type="group",
                    subject_id=f"execs-{tenant}",
                )
            )
            tuples.append(
                ReBACTuple(
                    tenant_id=tenant,
                    object_id=f"doc-{tenant}-ts-horizon",
                    relation="ethical_wall_deny",
                    subject_type="user",
                    subject_id=f"walled.{tenant}",
                )
            )

            principals[f"md:{tenant}"] = HumanPrincipal(
                tenant_id=tenant,
                subject_id=f"md.{tenant}",
                email=f"md@{tenant}.fin",
                display_name=f"MD {tenant}",
                department="CORP_DEV",
                groups=(f"execs-{tenant}", f"all-{tenant}"),
                scopes=("rag:read", "admin:control_plane"),
                clearance=ClearanceLevel.TOP_SECRET_MA,
                po_approval_limit_usd=250_000,
                auth_method="oidc",
                upstream_session_id=f"sess-md-{tenant}",
            )
            principals[f"walled_md:{tenant}"] = HumanPrincipal(
                tenant_id=tenant,
                subject_id=f"walled.{tenant}",
                email=f"walled@{tenant}.fin",
                display_name=f"Walled MD {tenant}",
                department="CORP_DEV",
                groups=(f"execs-{tenant}", f"all-{tenant}"),
                scopes=("rag:read",),
                clearance=ClearanceLevel.TOP_SECRET_MA,
                po_approval_limit_usd=50_000,
                auth_method="oidc",
                upstream_session_id=f"sess-walled-{tenant}",
            )
            principals[f"analyst:{tenant}"] = HumanPrincipal(
                tenant_id=tenant,
                subject_id=f"analyst.{tenant}",
                email=f"analyst@{tenant}.fin",
                display_name=f"Analyst {tenant}",
                department="EQUITY_RESEARCH",
                groups=(f"analysts-{tenant}", f"all-{tenant}"),
                scopes=("rag:read",),
                clearance=ClearanceLevel.INTERNAL,
                po_approval_limit_usd=0,
                auth_method="oidc",
                upstream_session_id=f"sess-analyst-{tenant}",
            )

        store.ingest_group_hierarchy(edges)
        store.ingest_chunks(chunks, tuples)

        agents = {
            "scale-exec-copilot": AgentManifest(
                agent_id="scale-exec-copilot",
                spiffe_id="spiffe://aegis.scale/agent/scale-exec-copilot",
                display_name="Scale Executive M&A Copilot",
                allowed_scopes=("rag:read", "admin:control_plane"),
                max_clearance=ClearanceLevel.TOP_SECRET_MA,
                max_ttl_seconds=300,
                owner_team="corp-dev",
            ),
            "scale-analyst-bot": AgentManifest(
                agent_id="scale-analyst-bot",
                spiffe_id="spiffe://aegis.scale/agent/scale-analyst-bot",
                display_name="Scale Analyst Research Bot",
                allowed_scopes=("rag:read",),
                max_clearance=ClearanceLevel.INTERNAL,
                max_ttl_seconds=180,
                owner_team="equity-research",
            ),
        }
        idp = _MultiTenantOIDCProvider(principals)
        broker = SSODelegationBroker(
            idp=idp,
            agent_registry=MeridianAgentRegistry(agents),
            revocation_store=InMemoryRevocationStore(),
            audit_ledger=audit,
        )
        rag_engine = SecureRAGEngine(broker=broker, store=store, audit_ledger=audit)

        # Pre-mint upstream OIDC subject tokens so worker threads stress live RFC 8693 exchange + RLS
        oidc_tokens: dict[str, str] = {k: idp.mint_oidc_token(k) for k in principals}

        with FinOpsTelemetryEngine() as finops:
            for tenant in TENANTS:
                finops.configure_budget(tenant, "CORP_DEV", 500.0)
                finops.configure_budget(tenant, "EQUITY_RESEARCH", 250.0)
                finops.configure_prepaid_commit(tenant, 0.05)

            roles: tuple[Literal["md", "walled_md", "analyst"], ...] = (
                "md",
                "walled_md",
                "analyst",
            )

            def _execute_single_op(op_idx: int) -> _ConcurrentOpOutcome:
                tenant = TENANTS[op_idx % len(TENANTS)]
                persona_role = roles[(op_idx // len(TENANTS)) % len(roles)]
                persona_key = f"{persona_role}:{tenant}"
                agent_id = (
                    "scale-analyst-bot" if persona_role == "analyst" else "scale-exec-copilot"
                )
                cost_center = "EQUITY_RESEARCH" if persona_role == "analyst" else "CORP_DEV"
                model_id = (
                    "qwen2.5-8b-awq-local"
                    if persona_role == "analyst"
                    else ("gpt-5-enterprise" if op_idx % 2 == 0 else "claude-4-sonnet")
                )

                t0 = time.perf_counter()
                exchanged = broker.exchange_token(
                    TokenExchangeRequest(
                        subject_token=oidc_tokens[persona_key],
                        subject_token_type="urn:ietf:params:oauth:token-type:access_token",
                        agent_id=agent_id,
                        requested_scopes=["rag:read"],
                    )
                )
                rag_res = rag_engine.retrieve(
                    bearer_token=exchanged.access_token,
                    request=RetrievalQuery(
                        query="Project Horizon credit facility liquidity covenant valuation",
                        top_k=25,
                    ),
                )

                uncached_in = 400 + (op_idx % 5) * 50
                cached_in = 1_600 + (op_idx % 3) * 200
                out_toks = 180
                ev = GenAITelemetryEvent(
                    event_id=f"ev-mt-scale-{op_idx:04d}",
                    trace_id=f"trace-mt-scale-{op_idx:04d}",
                    tenant_id=tenant,
                    cost_center=cost_center,
                    workflow_type="ma_diligence_memo",
                    human_subject=principals[persona_key].subject_id,
                    actor_spiffe_id=f"spiffe://aegis.scale/agent/{agent_id}",
                    model_id=model_id,
                    uncached_input_tokens=uncached_in,
                    cached_input_tokens=cached_in,
                    reasoning_tokens=60 if model_id != "qwen2.5-8b-awq-local" else 0,
                    output_tokens=out_toks,
                    onprem_gpu_compute_ms=35.0 if model_id == "qwen2.5-8b-awq-local" else 0.0,
                    outcome="VERIFIED_RESOLVED",
                )
                cost_usd = finops.record_event(ev)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0

                doc_ids = frozenset(c.document_id for c in rag_res.results)
                chunk_tenants = frozenset(chunk_to_tenant[c.chunk_id] for c in rag_res.results)
                max_clr = max(
                    (int(c.classification.to_clearance()) for c in rag_res.results),
                    default=0,
                )
                return _ConcurrentOpOutcome(
                    op_index=op_idx,
                    tenant_id=tenant,
                    persona_role=persona_role,
                    effective_clearance=exchanged.effective_clearance,
                    returned_doc_ids=doc_ids,
                    returned_chunk_tenants=chunk_tenants,
                    max_chunk_clearance=max_clr,
                    db_role=rag_res.security_receipt.db_execution_role,
                    rls_forced=rag_res.security_receipt.rls_forced,
                    latency_ms=elapsed_ms,
                    attributed_cost_usd=cost_usd,
                    uncached_input_tokens=uncached_in,
                    cached_input_tokens=cached_in,
                )

            with ThreadPoolExecutor(max_workers=12) as executor:
                outcomes = list(executor.map(_execute_single_op, range(240)))

            assert len(outcomes) == 240

            # 1. Assert 0 cross-tenant leaks, 0 ethical_wall_deny leaks, and 0 clearance leaks
            for out in outcomes:
                t = out.tenant_id
                assert out.db_role == "aegis_app_runtime"
                assert out.rls_forced is True
                assert out.returned_chunk_tenants == frozenset({t}), (
                    f"Cross-tenant RLS leak on op {out.op_index}: caller={t} got {out.returned_chunk_tenants}"
                )
                assert out.max_chunk_clearance <= int(out.effective_clearance)

                if out.persona_role == "md":
                    assert out.returned_doc_ids == frozenset(
                        {
                            f"doc-{t}-pub",
                            f"doc-{t}-int",
                            f"doc-{t}-conf",
                            f"doc-{t}-rest",
                            f"doc-{t}-ts-horizon",
                        }
                    )
                elif out.persona_role == "walled_md":
                    assert f"doc-{t}-ts-horizon" not in out.returned_doc_ids
                    assert out.returned_doc_ids == frozenset(
                        {
                            f"doc-{t}-pub",
                            f"doc-{t}-int",
                            f"doc-{t}-conf",
                            f"doc-{t}-rest",
                        }
                    )
                else:
                    assert out.returned_doc_ids == frozenset(
                        {f"doc-{t}-pub", f"doc-{t}-int"}
                    )

            # 2. Compute and assert bounded p50 / p95 / p99 latencies across 240 concurrent ops
            sorted_latencies = sorted(o.latency_ms for o in outcomes)
            p50_ms = _percentile(sorted_latencies, 50.0)
            p95_ms = _percentile(sorted_latencies, 95.0)
            p99_ms = _percentile(sorted_latencies, 99.0)
            assert 0.0 < p50_ms <= p95_ms <= p99_ms < 5_000.0

            # 3. Verify zero connection-pool slot leaks & clean IDLE transaction state on all 8 slots
            with ExitStack() as stack:
                leased_conns = [stack.enter_context(pool.connection()) for _ in range(8)]
                assert len(leased_conns) == 8
                for conn in leased_conns:
                    assert not conn.closed and not conn.broken
                    assert conn.info.transaction_status == pq.TransactionStatus.IDLE

            # 4. Verify per-tenant SHA-256 hash-chained PostgreSQL audit ledger integrity
            intact, summary = audit.verify_integrity()
            assert intact is True, summary

            # 5. Deterministic FinOps unit-economics attribution across all 4 tenants (60 ops/tenant)
            total_spend_usd = sum(o.attributed_cost_usd for o in outcomes)
            cost_per_1k_requests_usd = round((total_spend_usd / 240.0) * 1000.0, 4)
            total_uncached = sum(o.uncached_input_tokens for o in outcomes)
            total_cached = sum(o.cached_input_tokens for o in outcomes)
            token_cache_hit_ratio = round(total_cached / (total_uncached + total_cached), 4)

            assert 0.50 < cost_per_1k_requests_usd < 25.00
            assert 0.70 < token_cache_hit_ratio < 0.90

            for tenant in TENANTS:
                roi_reports = finops.department_roi_reports(tenant)
                assert len(roi_reports) == 2
                assert sum(r.total_events for r in roi_reports) == 60
                tenant_expected_spend = round(
                    sum(o.attributed_cost_usd for o in outcomes if o.tenant_id == tenant), 4
                )
                tenant_reported_spend = round(sum(r.total_ai_spend_usd for r in roi_reports), 4)
                assert abs(tenant_reported_spend - tenant_expected_spend) <= 0.0005
                assert all(r.net_roi_usd > 0.0 for r in roi_reports)

                focus_rows = finops.export_focus_chargeback(tenant)
                assert len(focus_rows) == 2
                assert all(row["BillingAccountId"] == tenant for row in focus_rows)
                assert {row["SubAccountId"] for row in focus_rows} == {
                    "CORP_DEV",
                    "EQUITY_RESEARCH",
                }

                invoice = finops.generate_billing_invoice(tenant)
                assert invoice.tenant_id == tenant
                assert invoice.prepaid_commit_usd == 0.05
                assert round(invoice.prepaid_drawdown_usd + invoice.overage_due_usd, 4) == round(
                    invoice.gross_usage_usd, 4
                )
                assert len(invoice.webhook_hmac_sha256) == 64
    finally:
        pool.close()
