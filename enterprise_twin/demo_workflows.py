"""Resettable Multi-Service Enterprise Workflow Executor for the Buyer Demo Workbench.

Wires genuine domain services (`SSODelegationBroker`, `LocalQuantizedTriageRouter`,
`LegacyIngestionPipeline`, `SecureRAGEngine`, `DeterministicPIIProxy`, `FailoverChatBackend`,
`MCPERPBridgeServer`, `DurableApprovalGate`, `FinOpsTelemetryEngine`, `ShadowReplayHarness`,
`ControlPlaneService`, and licensed `EnterpriseGraphRAGEngine` / `AutomatedRunbookExecutor`)
without bypassing authentication, row-level authorization, Separation-of-Duties, or licensing.
"""

from __future__ import annotations

import shutil
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

from admin_control_plane.portal_api import ControlPlaneService
from aegis_core.audit import InMemoryAuditLedger, PostgresAuditLedger
from aegis_core.crypto import SigningKeyPair
from aegis_core.edition import (
    EnterpriseLicenseVerifier,
    mint_enterprise_entitlement_jwt,
)
from aegis_core.models import (
    DelegatedTokenClaims,
    DocumentChunk,
    ReBACGroupHierarchyEdge,
    ReBACTuple,
    ScoredChunk,
    TokenExchangeRequest,
)
from aegis_core.ports import AuditLedgerPort, RetrievalStorePort
from aegis_core.resilience import TransientDependencyError
from aegis_core.telemetry import AegisTelemetry
from aegis_enterprise.automated_runbooks import AutomatedRunbookExecutor
from aegis_enterprise.graph_rag import EnterpriseGraphRAGEngine, KnowledgeGraphEdge
from edge_triage_router.local_runtimes import FailoverChatBackend
from edge_triage_router.router import (
    DeterministicOnPremClassifierAdapter,
    LocalQuantizedTriageRouter,
)
from enterprise_twin.corpus_seed.historical_tickets import generate_500_historical_tickets
from enterprise_twin.corpus_seed.meridian_corpus import build_meridian_corpus
from enterprise_twin.idp_seed.meridian_idp import (
    MERIDIAN_PERSONAS,
    MeridianAgentRegistry,
    MeridianIdentityProvider,
)
from enterprise_twin.in_memory_redis import InMemoryRedisDouble
from enterprise_twin.soap_erp_mock.sap_soap_server import LegacySAPSoapTwin
from finops_telemetry.engine import FinOpsTelemetryEngine, GenAITelemetryEvent
from legacy_ingestor.pipeline import LegacyIngestionPipeline
from mcp_erp_bridge.bridge import DirectInProcessSOAPTransport, MCPERPBridgeServer
from pii_unmasking_proxy.proxy import DeterministicPIIProxy
from pii_unmasking_proxy.vault import EnvelopeEncryptedPIIVault
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.engine import SecureRAGEngine
from secure_rag_engine.store import PostgresRLSRetrievalStore
from shadow_replay_harness.harness import ShadowReplayHarness
from sso_delegation_broker.broker import SSODelegationBroker
from sso_delegation_broker.revocation import RedisRevocationStore
from temporal_approval_gate.gate import DurableApprovalGate


class _InMemoryReBACFallbackStore:
    """Honest in-memory ReBAC + MAC clearance fallback used ONLY when PostgreSQL is absent."""

    def __init__(self) -> None:
        self._chunks: dict[str, DocumentChunk] = {}
        self._tuples: list[ReBACTuple] = []

    def ingest_chunks(self, chunks: list[DocumentChunk], rebac_tuples: list[ReBACTuple]) -> int:
        for ch in chunks:
            self._chunks[ch.chunk_id] = ch
        self._tuples.extend(rebac_tuples)
        return len(chunks)

    def upsert_rebac_hierarchy_and_tuples(
        self, *, edges: list[ReBACGroupHierarchyEdge], tuples: list[ReBACTuple]
    ) -> None:
        _ = edges
        self._tuples.extend(tuples)

    def replace_user_groups(self, *, tenant_id: str, user_sub: str, groups: tuple[str, ...]) -> None:
        _ = (tenant_id, user_sub, groups)

    def retrieve_authorized(
        self, claims: DelegatedTokenClaims, query: str, top_k: int
    ) -> tuple[list[ScoredChunk], str, bool]:
        q_terms = {w.lower() for w in query.replace("-", " ").split() if len(w) >= 3}
        user_groups = set(claims.groups)
        visible: list[ScoredChunk] = []
        for ch in self._chunks.values():
            if ch.tenant_id != claims.tenant_id or ch.clearance_required > claims.clearance:
                continue
            denied = any(
                t.tenant_id == ch.tenant_id
                and t.object_id == ch.document_id
                and t.relation == "ethical_wall_deny"
                and (
                    (t.subject_type == "user" and t.subject_id == claims.sub)
                    or (t.subject_type == "group" and t.subject_id in user_groups)
                )
                for t in self._tuples
            )
            if denied:
                continue
            allowed = any(
                t.tenant_id == ch.tenant_id
                and t.object_id == ch.document_id
                and t.relation in ("viewer", "editor", "owner")
                and (
                    (t.subject_type == "user" and t.subject_id == claims.sub)
                    or (t.subject_type == "group" and t.subject_id in user_groups)
                )
                for t in self._tuples
            )
            if not allowed:
                continue
            haystack = f"{ch.title} {ch.content}".lower()
            hits = sum(1 for term in q_terms if term in haystack)
            score = round(0.025 + (0.015 * hits), 4)
            visible.append(
                ScoredChunk(
                    chunk_id=ch.chunk_id,
                    document_id=ch.document_id,
                    title=ch.title,
                    source_uri=ch.source_uri,
                    source_system=ch.source_system,
                    page_or_record_ref=ch.page_or_record_ref,
                    classification=ch.classification,
                    content=ch.content,
                    dense_score=min(0.99, 0.55 + 0.08 * hits),
                    lexical_score=min(0.99, 0.25 + 0.12 * hits),
                    rrf_score=score,
                    rerank_score=score,
                    department_owner=ch.department_owner,
                )
            )
        visible.sort(key=lambda c: c.rrf_score, reverse=True)
        return visible[:top_k], "aegis_in_memory_rebac_fallback", False


class _SimulatedCloudOutageLLM:
    """Simulates a frontier cloud HTTP 503 outage to exercise real FailoverChatBackend."""

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        _ = masked_messages
        raise TransientDependencyError(f"Upstream cloud endpoint ({model}) returned HTTP 503")

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        _ = masked_messages
        raise TransientDependencyError(f"Upstream cloud stream ({model}) returned HTTP 503")


class _SimulatedLocalAWQFallbackLLM:
    """Twin local quantized response proving raw SSN/PAN never crossed the PII proxy boundary."""

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        prompt = masked_messages[-1]["content"] if masked_messages else ""
        return f"[{model} local enclave] Verified settlement instructions for {prompt}"

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        _ = (masked_messages, model)
        yield "[qwen2.5-8b-awq-local] Cleared wire memo for <PER"
        yield "SON_001> (Tax ID <SS"
        yield "N_001>)."


class DemoWorkbenchRuntime:
    """Self-contained, resettable 12-module + V3 demo orchestrator for PE & partner diligence."""

    def __init__(
        self,
        *,
        postgres_dsn: str | None = None,
        initial_risks: list[dict[str, str]] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._postgres_dsn = postgres_dsn
        self._default_risks = [dict(r) for r in (initial_risks or [])]
        self._wal_dir = Path(tempfile.mkdtemp(prefix="aegis_demo_wb_"))
        self._enterprise_enabled = False
        self._vendor_lic_key = SigningKeyPair.generate_es256()
        self.risks: list[dict[str, str]] = [dict(r) for r in self._default_risks]
        self._pending_workflows: set[str] = set()
        self._init_components()

    def _init_components(self) -> None:
        self.telemetry = AegisTelemetry("aegis-demo-workbench")
        self.shared_redis = InMemoryRedisDouble()
        self.revocation = RedisRevocationStore(self.shared_redis)
        self.idp = MeridianIdentityProvider()
        self.agents = MeridianAgentRegistry()

        self.audit: AuditLedgerPort
        self.store: RetrievalStorePort
        if self._postgres_dsn:
            pg_store = PostgresRLSRetrievalStore(
                dsn=self._postgres_dsn, embedder=DeterministicFinancialEmbedder(dim=64)
            )
            pg_store.apply_migrations()
            self.store = pg_store
            self.audit = PostgresAuditLedger(dsn=self._postgres_dsn)
            self.storage_backend = "postgresql_force_rls"
            self.storage_disclosure = (
                "Live PostgreSQL FORCE ROW LEVEL SECURITY active (SET LOCAL ROLE aegis_app_runtime)."
            )
            dir_store: Any = pg_store
        else:
            mem_store = _InMemoryReBACFallbackStore()
            self.store = mem_store
            self.audit = InMemoryAuditLedger()
            self.storage_backend = "in_memory_fallback"
            self.storage_disclosure = (
                "In-memory ReBAC fallback active (no PostgreSQL DSN detected); launch via "
                "'make demo' (with local Postgres) or 'make demo-docker' for kernel FORCE RLS."
            )
            dir_store = mem_store

        chunks, tuples = build_meridian_corpus()
        self.store.ingest_chunks(chunks, tuples)

        self.broker = SSODelegationBroker(
            idp=self.idp,
            agent_registry=self.agents,
            revocation_store=self.revocation,
            audit_ledger=self.audit,
            telemetry=self.telemetry,
        )
        self.triage = LocalQuantizedTriageRouter(
            broker=self.broker,
            classifier=DeterministicOnPremClassifierAdapter(),
            audit_ledger=self.audit,
        )
        self.ingestor = LegacyIngestionPipeline(retrieval_store=self.store, audit_ledger=self.audit)
        self.rag = SecureRAGEngine(
            broker=self.broker, store=self.store, audit_ledger=self.audit, telemetry=self.telemetry
        )
        self.sap_twin = LegacySAPSoapTwin()
        self.mcp_bridge = MCPERPBridgeServer(
            broker=self.broker,
            soap_transport=DirectInProcessSOAPTransport(self.sap_twin),
            audit_ledger=self.audit,
            telemetry=self.telemetry,
            durable_outbox_path=self._wal_dir / "mcp_outbox.sqlite3",
        )
        self.failover_llm = FailoverChatBackend(
            primary_cloud=_SimulatedCloudOutageLLM(),
            local_fallback=_SimulatedLocalAWQFallbackLLM(),
            telemetry=self.telemetry,
        )
        self.pii_proxy = DeterministicPIIProxy(
            broker=self.broker,
            vault=EnvelopeEncryptedPIIVault(shared_kv_client=self.shared_redis),
            upstream_llm=self.failover_llm,
            audit_ledger=self.audit,
        )
        self.approval_gate = DurableApprovalGate(
            db_path=self._wal_dir / "temporal_gate.sqlite3",
            broker=self.broker,
            mcp_bridge=self.mcp_bridge,
            audit_ledger=self.audit,
        )
        self.finops = FinOpsTelemetryEngine(db_path=self._wal_dir / "finops.sqlite3")
        self._seed_illustrative_finops()
        self.replay = ShadowReplayHarness()
        self.tickets_500 = generate_500_historical_tickets(500)
        self.control_plane = ControlPlaneService(
            broker=self.broker,
            replay_harness=self.replay,
            golden_tickets=self.tickets_500,
            finops_engine=self.finops,
            telemetry=self.telemetry,
            audit_ledger=self.audit,
            db_path=self._wal_dir / "control_plane.sqlite3",
            directory_store=dir_store,
            revocation_store=self.revocation,
        )
        self.control_plane.register_policy_metadata_for_explain(tuples=tuples)

        self.license_verifier = EnterpriseLicenseVerifier(
            vendor_public_jwk=self._vendor_lic_key.public_jwk
        )
        self.graph_rag = EnterpriseGraphRAGEngine(
            license_verifier=self.license_verifier,
            broker=self.broker,
            retrieval_store=self.store,
            audit_ledger=self.audit,
        )
        self.graph_rag.index_edges(
            [
                KnowledgeGraphEdge(
                    tenant_id="meridian-fin",
                    source_entity="Helios Semiconductor",
                    relation="target_of_deal",
                    target_entity="Project Chronos",
                    provenance_document_id="doc-chronos-valuation",
                ),
                KnowledgeGraphEdge(
                    tenant_id="meridian-fin",
                    source_entity="Project Chronos",
                    relation="divestiture_cap_usd_95m",
                    target_entity="Lithography Subsystem",
                    provenance_document_id="doc-chronos-spa-draft",
                ),
            ]
        )
        self.runbooks = AutomatedRunbookExecutor(
            license_verifier=self.license_verifier,
            broker=self.broker,
            audit_ledger=self.audit,
        )

    def _seed_illustrative_finops(self) -> None:
        for idx, dept in enumerate(("CORP_DEV_MA", "FINANCE_OPS", "EQUITY_RESEARCH")):
            self.finops.record_event(
                GenAITelemetryEvent(
                    event_id=f"seed-finops-{idx}",
                    trace_id=f"trace-seed-{idx}",
                    tenant_id="meridian-fin",
                    cost_center=dept,
                    workflow_type="synthetic_demo_seed",
                    human_subject="elena.vance",
                    actor_spiffe_id="spiffe://meridian.fin/agent/meridian-ma-copilot",
                    model_id="qwen2.5-8b-awq-local",
                    uncached_input_tokens=1_800,
                    cached_input_tokens=12_000,
                    reasoning_tokens=400,
                    output_tokens=500,
                    outcome="VERIFIED_RESOLVED",
                )
            )

    def _active_license_jwt(self) -> str | None:
        if not self._enterprise_enabled:
            return None
        return mint_enterprise_entitlement_jwt(
            vendor_signing_key=self._vendor_lic_key,
            tenant_id="meridian-fin",
            features=["graph_rag", "automated_runbooks"],
        )

    def reset(self) -> dict[str, Any]:
        with self._lock:
            shutil.rmtree(self._wal_dir, ignore_errors=True)
            self._wal_dir = Path(tempfile.mkdtemp(prefix="aegis_demo_wb_"))
            self._enterprise_enabled = False
            self._pending_workflows.clear()
            self.risks = [dict(r) for r in self._default_risks]
            self._init_components()
            return self.runtime_state_view()

    def set_enterprise_license(self, enabled: bool) -> dict[str, Any]:
        with self._lock:
            self._enterprise_enabled = bool(enabled)
            return self.runtime_state_view()

    def runtime_state_view(self) -> dict[str, Any]:
        with self._lock:
            intact, _ = self.audit.verify_integrity()
            return {
                "demo_twin_enabled": True,
                "storage_backend": self.storage_backend,
                "storage_disclosure": self.storage_disclosure,
                "enterprise_license_enabled": self._enterprise_enabled,
                "enterprise_tier": "enterprise" if self._enterprise_enabled else "community",
                "active_workflows_pending_approval": len(self._pending_workflows),
                "audit_record_count": len(self.audit.list_records()),
                "audit_chain_intact": intact,
            }

    def mint_demo_admin_token(self) -> dict[str, Any]:
        with self._lock:
            tok = self.broker.exchange_token(
                TokenExchangeRequest(
                    subject_token=self.idp.issue_oidc_token_for_persona("david.kim"),
                    subject_token_type="urn:ietf:params:oauth:token-type:access_token",
                    agent_id="meridian-admin-console",
                    requested_scopes=["admin:control_plane", "admin:prompts:write", "admin:traces:read"],
                )
            )
            return {
                "access_token": tok.access_token,
                "subject": "david.kim",
                "scopes": tok.scope.split(),
                "expires_in": tok.expires_in,
            }

    @staticmethod
    def list_personas() -> list[dict[str, Any]]:
        roles = {
            "elena.vance": "Managing Director, M&A",
            "priya.nair": "VP Procurement & Vendor Ops",
            "marcus.chen": "Junior Equity Analyst",
            "david.kim": "Director, IT Platform & SRE",
        }
        out: list[dict[str, Any]] = []
        for pid in ("elena.vance", "priya.nair", "marcus.chen", "david.kim"):
            p = MERIDIAN_PERSONAS[pid]
            out.append(
                {
                    "persona_id": pid,
                    "display_name": p.display_name,
                    "role_title": roles[pid],
                    "department": p.department,
                    "clearance_label": f"{p.clearance.name} ({int(p.clearance)})",
                    "po_approval_limit_usd": p.po_approval_limit_usd,
                    "groups": list(p.groups),
                }
            )
        return out

    @staticmethod
    def list_scenarios() -> list[dict[str, str]]:
        return [
            {
                "scenario_id": "ma_diligence_and_po_success",
                "title": "1. Authorized M&A + COBOL RAG + PII Failover + Under-$50k SAP PO",
                "default_persona": "elena.vance",
                "outcome_type": "DETERMINISTIC_SUCCESS",
                "summary": (
                    "Demonstrates RFC 8693 delegation, local MNPI triage, CP037 COBOL ingestion, "
                    "authorized RLS retrieval (+ optional V3 GraphRAG), PII masking with automatic "
                    "cloud-503-to-local failover, and an authorized $24,500 SAP PO."
                ),
            },
            {
                "scenario_id": "unauthorized_mnpi_and_blocked_vendor_denied",
                "title": "2. Policy-Denied Path (RLS Zero-Row + Blocked Vendor + Open-Core Gate)",
                "default_persona": "marcus.chen",
                "outcome_type": "POLICY_DENIED",
                "summary": (
                    "Junior Analyst Marcus Chen attempts to read TOP_SECRET_MA Project Chronos "
                    "files (blocked by RLS + Policy Explain), a debarred SPERR=X SAP vendor is "
                    "refused, and the Enterprise V3 license gate is tested."
                ),
            },
            {
                "scenario_id": "high_value_po_human_approval_sod",
                "title": "3. High-Risk $75,000 PO -> Human Approval & Four-Eyes SoD",
                "default_persona": "priya.nair",
                "outcome_type": "APPROVAL_REQUIRED",
                "summary": (
                    "VP Procurement Priya Nair submits a $75,000 advisory PO exceeding the $50,000 "
                    "autonomous ceiling. Workflow pauses in DurableApprovalGate so you can test "
                    "blocked self-approval (Four-Eyes SoD) vs. independent MD sign-off."
                ),
            },
        ]

    def run_scenario(self, scenario_id: str) -> dict[str, Any]:
        from enterprise_twin.demo_scenario_runners import execute_demo_scenario

        return execute_demo_scenario(self, scenario_id)

    def approve_workflow(
        self,
        *,
        workflow_id: str,
        approver_persona: str,
        action: Literal["approve", "reject"] = "approve",
    ) -> dict[str, Any]:
        from enterprise_twin.demo_scenario_runners import execute_workflow_approval

        return execute_workflow_approval(
            self,
            workflow_id=workflow_id,
            approver_persona=approver_persona,
            action=action,
        )

    def get_risks(self) -> list[dict[str, str]]:
        with self._lock:
            return [dict(r) for r in self.risks]

    def update_risks(self, updated: list[dict[str, str]]) -> list[dict[str, str]]:
        required = {"risk_id", "category", "title", "owner", "priority", "evidence_required", "status"}
        cleaned: list[dict[str, str]] = []
        for idx, item in enumerate(updated):
            missing = required - set(item.keys())
            if missing:
                raise ValueError(f"Risk item #{idx} missing required fields: {sorted(missing)}")
            cleaned.append({k: str(item[k]).strip() for k in sorted(required)})
        with self._lock:
            self.risks = cleaned
            return [dict(r) for r in self.risks]
