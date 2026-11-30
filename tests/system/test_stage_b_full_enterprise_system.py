"""System tests for Stage B Full Enterprise Architecture, Runtime Host & Live TS <-> FastAPI TCP."""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pytest
import uvicorn
from enterprise_twin.in_memory_redis import InMemoryRedisDouble
from enterprise_twin.soap_erp_mock.sap_soap_server import LegacySAPSoapTwin
from fastapi import FastAPI
from fastapi.testclient import TestClient

from admin_control_plane.scim_directory import SCIM_USER_SCHEMA
from aegis_core.audit import PostgresAuditLedger
from aegis_core.crypto import SigningKeyPair, compute_jwk_thumbprint_from_public_jwk
from aegis_core.edition import EnterpriseLicenseVerifier, mint_enterprise_entitlement_jwt
from aegis_core.models import (
    AgentManifest,
    ClearanceLevel,
    DocumentChunk,
    DocumentClassification,
    HumanPrincipal,
    ReBACTuple,
    TokenExchangeRequest,
)
from aegis_core.resilience import TransientDependencyError
from aegis_core.settings import AegisServiceSettings
from aegis_core.sli_metrics import SLIRegistry
from aegis_enterprise.automated_runbooks import (
    AutomatedRunbookExecutor as EnterpriseRunbookAutomator,
)
from aegis_enterprise.graph_rag import EnterpriseGraphRAGEngine, KnowledgeGraphEdge
from arch_scoper.discovery_interview import (
    StakeholderDiscoverySession,
    StakeholderInterviewResponse,
)
from arch_scoper.scoper import ArchitectureScoperEngine, validate_mermaid_flowchart_syntax
from edge_triage_router.local_runtimes import FailoverChatBackend, LlamaCppGGUFAdapter
from finops_telemetry.billing_and_health import (
    QualitySignalSample,
    SilentFailureHealthMonitor,
    UsageBasedBillingMeter,
)
from finops_telemetry.engine import GenAITelemetryEvent
from mcp_erp_bridge.app import create_mcp_erp_app
from mcp_erp_bridge.bridge import DirectInProcessSOAPTransport, MCPERPBridgeServer
from mcp_erp_bridge.rest_oracle_browser import OracleERPConnectorAdapter
from pii_unmasking_proxy.proxy import (
    ChatCompletionRequest,
    ChatMessage,
    DeterministicPIIProxy,
    ToolCallFunctionSpec,
)
from pii_unmasking_proxy.vault import EnvelopeEncryptedPIIVault
from runtime_host.bootstrap import create_service_app_from_env
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.store import PostgresRLSRetrievalStore
from sso_delegation_broker.broker import SSODelegationBroker
from sso_delegation_broker.dpop_ssf import mint_dpop_proof
from sso_delegation_broker.revocation import RedisRevocationStore
from sso_delegation_broker.saml_provider import (
    SAML2XMLDSigIdentityProvider,
    mint_xmldsig_saml2_assertion,
)
from temporal_approval_gate.app import create_approval_gate_app
from temporal_approval_gate.gate import DurableApprovalGate
from temporal_approval_gate.teams_and_temporal import (
    TeamsDecisionPayload,
    sign_teams_webhook_hmac,
)

pytestmark = pytest.mark.system

REPO_ROOT = Path(__file__).resolve().parents[2]


class _SystemAgentRegistry:
    def __init__(self, agents: list[AgentManifest]) -> None:
        self._by_id = {a.agent_id: a for a in agents}

    def get_agent(self, agent_id: str) -> AgentManifest | None:
        return self._by_id.get(agent_id)


class _OutageCloudChatBackend:
    """Simulates a transient HTTP 503 outage on the primary frontier cloud LLM endpoint."""

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        _ = masked_messages
        raise TransientDependencyError(f"Primary cloud model {model} returned HTTP 503")

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        _ = masked_messages
        raise TransientDependencyError(f"Primary cloud stream {model} returned HTTP 503")


def _build_saml_idp_and_minter() -> tuple[
    SigningKeyPair,
    SAML2XMLDSigIdentityProvider,
    Any,
]:
    idp_key = SigningKeyPair.generate_es256()
    saml_idp = SAML2XMLDSigIdentityProvider(
        expected_issuer="https://idp.meridian.fin/saml2",
        sp_audience="aegis-sp",
        sp_recipient_acs_url="https://sp.meridian.fin/saml2/acs",
        idp_public_key_pem=idp_key.public_pem,
    )

    def _mint_saml(
        sub: str,
        *,
        groups: tuple[str, ...],
        scopes: tuple[str, ...],
        clearance: ClearanceLevel,
        po_limit_usd: int,
    ) -> str:
        return mint_xmldsig_saml2_assertion(
            idp_signing_key=idp_key,
            issuer="https://idp.meridian.fin/saml2",
            sp_audience="aegis-sp",
            sp_recipient_acs_url="https://sp.meridian.fin/saml2/acs",
            principal=HumanPrincipal(
                tenant_id="meridian-fin",
                subject_id=sub,
                email=f"{sub}@meridian.fin",
                display_name=sub,
                department="FINANCE",
                groups=groups,
                scopes=scopes,
                clearance=clearance,
                po_approval_limit_usd=po_limit_usd,
                auth_method="saml2",
                upstream_session_id=f"saml-sess-{sub}",
            ),
        )

    return idp_key, saml_idp, _mint_saml


def _system_agents() -> _SystemAgentRegistry:
    return _SystemAgentRegistry(
        [
            AgentManifest(
                agent_id="stageb-enterprise-worker",
                spiffe_id="spiffe://meridian.fin/agent/stageb-enterprise-worker",
                display_name="Stage B Enterprise Orchestrator",
                allowed_scopes=(
                    "rag:read",
                    "erp:po:create",
                    "admin:control_plane",
                    "admin:prompts:write",
                    "admin:traces:read",
                ),
                max_clearance=ClearanceLevel.TOP_SECRET_MA,
                max_ttl_seconds=300,
                owner_team="PLATFORM_SEC",
            ),
            AgentManifest(
                agent_id="meridian-temporal-approver",
                spiffe_id="spiffe://meridian.fin/agent/meridian-temporal-approver",
                display_name="Meridian Temporal Approver",
                allowed_scopes=("rag:read", "erp:po:create", "erp:po:approve"),
                max_clearance=ClearanceLevel.TOP_SECRET_MA,
                max_ttl_seconds=300,
                owner_team="FINANCE_SEC",
            ),
            AgentManifest(
                agent_id="stageb-quarantine-target",
                spiffe_id="spiffe://meridian.fin/agent/stageb-quarantine-target",
                display_name="Stage B Quarantine Target Agent",
                allowed_scopes=("rag:read",),
                max_clearance=ClearanceLevel.INTERNAL,
                max_ttl_seconds=180,
                owner_team="RESEARCH",
            ),
        ]
    )


def test_system_stage_b_all_modules_enterprise_v3_and_runtime_host(
    pg_rls_dsn: str,
    tmp_path: Path,
) -> None:
    """Verify end-to-end Stage B + Enterprise V3 system flow on live Postgres RLS & runtime_host."""
    doc_ma_id = "doc-sys-stageb-ma-1"
    doc_scim_id = "doc-sys-stageb-scim-2"
    grp_ma = "deal_chronos_sys_stageb"
    grp_scim = "scim_treasury_sys_stageb"
    scim_user_sub = "scim.stageb.analyst"

    pg_store = PostgresRLSRetrievalStore(
        dsn=pg_rls_dsn,
        embedder=DeterministicFinancialEmbedder(),
    )
    pg_store.apply_migrations()
    pg_audit = PostgresAuditLedger(dsn=pg_rls_dsn)

    _idp_key, saml_idp, mint_saml = _build_saml_idp_and_minter()
    agent_reg = _system_agents()
    shared_redis = InMemoryRedisDouble()
    shared_revocation = RedisRevocationStore(shared_redis)
    enclave_key = SigningKeyPair.generate_es256()

    prod_settings = AegisServiceSettings(
        demo_twin_enabled=False,
        postgres_dsn=pg_rls_dsn,
        redis_url="redis://unused:6379/0",
        jwt_signing_private_key_pem=enclave_key.private_pem.decode("utf-8"),
    )

    prev_wal_dir = os.environ.get("AEGIS_WAL_DIR")
    os.environ["AEGIS_WAL_DIR"] = str(tmp_path)
    try:
        sso_app: FastAPI = create_service_app_from_env(
            "sso-delegation-broker",
            settings_override=prod_settings,
            redis_client_override=shared_redis,
            idp_override=saml_idp,
            agent_registry_override=agent_reg,
        )
        rag_app: FastAPI = create_service_app_from_env(
            "secure-rag-engine",
            settings_override=prod_settings,
            redis_client_override=shared_redis,
            idp_override=saml_idp,
            agent_registry_override=agent_reg,
        )
        finops_app: FastAPI = create_service_app_from_env(
            "finops-telemetry",
            settings_override=prod_settings,
            redis_client_override=shared_redis,
            idp_override=saml_idp,
            agent_registry_override=agent_reg,
        )
        cp_app: FastAPI = create_service_app_from_env(
            "admin-control-plane",
            settings_override=prod_settings,
            redis_client_override=shared_redis,
            idp_override=saml_idp,
            agent_registry_override=agent_reg,
        )

        sso_client = TestClient(sso_app)
        rag_client = TestClient(rag_app)
        finops_client = TestClient(finops_app)
        cp_client = TestClient(cp_app)

        # 1. Mint W3C XML-DSig SAML 2.0 assertion -> RFC 8693 + DPoP token exchange
        dpop_key = SigningKeyPair.generate_es256()
        dpop_jkt = compute_jwk_thumbprint_from_public_jwk(dpop_key.public_jwk)
        elena_saml = mint_saml(
            "elena.vance",
            groups=(grp_ma, grp_scim),
            scopes=("rag:read", "erp:po:create", "admin:control_plane"),
            clearance=ClearanceLevel.TOP_SECRET_MA,
            po_limit_usd=45_000,
        )
        token_dpop_proof = mint_dpop_proof(
            holder_key=dpop_key,
            htm="POST",
            htu="http://testserver/v1/oauth/token",
            jti="dpop-stageb-sys-exchange-1",
        )
        dpop_tok_resp = sso_client.post(
            "/v1/oauth/token",
            headers={"DPoP": token_dpop_proof},
            json={
                "subject_token": elena_saml,
                "subject_token_type": "urn:ietf:params:oauth:token-type:saml2",
                "agent_id": "stageb-enterprise-worker",
                "requested_scopes": ["rag:read", "erp:po:create", "admin:control_plane"],
                "dpop_jkt": dpop_jkt,
            },
        )
        assert dpop_tok_resp.status_code == 200
        assert dpop_tok_resp.json()["token_type"] == "DPoP"
        elena_dpop_jwt = str(dpop_tok_resp.json()["access_token"])

        # Replaying the exact same DPoP proof JTI must be rejected by RedisReplayNonceStore
        replay_resp = sso_client.post(
            "/v1/oauth/token",
            headers={"DPoP": token_dpop_proof},
            json={
                "subject_token": elena_saml,
                "subject_token_type": "urn:ietf:params:oauth:token-type:saml2",
                "agent_id": "stageb-enterprise-worker",
                "requested_scopes": ["rag:read"],
                "dpop_jkt": dpop_jkt,
            },
        )
        assert replay_resp.status_code == 401

        admin_saml = mint_saml(
            "david.kim",
            groups=("platform_admins",),
            scopes=("admin:control_plane", "admin:prompts:write", "admin:traces:read", "rag:read"),
            clearance=ClearanceLevel.TOP_SECRET_MA,
            po_limit_usd=0,
        )
        admin_tok = str(
            sso_client.post(
                "/v1/oauth/token",
                json={
                    "subject_token": admin_saml,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:saml2",
                    "agent_id": "stageb-enterprise-worker",
                    "requested_scopes": [
                        "admin:control_plane",
                        "admin:prompts:write",
                        "admin:traces:read",
                        "rag:read",
                    ],
                },
            ).json()["access_token"]
        )

        # 2. Provision SCIM 2.0 `/Users` + PostgreSQL ReBAC write-through & FORCE RLS verification
        pg_store.ingest_chunks(
            [
                DocumentChunk(
                    chunk_id="chk-sys-stageb-ma-1",
                    document_id=doc_ma_id,
                    tenant_id="meridian-fin",
                    title="Project Chronos M&A Synergy Dossier",
                    source_uri="s3://meridian-ma/chronos-synergy.pdf",
                    source_system="sharepoint_ma",
                    page_or_record_ref="p1",
                    classification=DocumentClassification.TOP_SECRET_MA,
                    clearance_required=ClearanceLevel.TOP_SECRET_MA,
                    content=(
                        "Project Chronos acquires Helios Semiconductor with USD 420M EBITDA synergy"
                    ),
                    department_owner="CORP_DEV",
                ),
                DocumentChunk(
                    chunk_id="chk-sys-stageb-scim-2",
                    document_id=doc_scim_id,
                    tenant_id="meridian-fin",
                    title="Apex Photonics Treasury Escrow Playbook",
                    source_uri="kb://treasury/apex-escrow",
                    source_system="policy_kb",
                    page_or_record_ref="p2",
                    classification=DocumentClassification.CONFIDENTIAL,
                    clearance_required=ClearanceLevel.CONFIDENTIAL,
                    content=(
                        "Apex Photonics treasury escrow liquidity settlement under Project Chronos"
                    ),
                    department_owner="FINANCE",
                ),
            ],
            [
                ReBACTuple(
                    tenant_id="meridian-fin",
                    object_id=doc_ma_id,
                    relation="viewer",
                    subject_type="group",
                    subject_id=grp_ma,
                ),
                ReBACTuple(
                    tenant_id="meridian-fin",
                    object_id=doc_scim_id,
                    relation="viewer",
                    subject_type="group",
                    subject_id=grp_scim,
                ),
            ],
        )

        # Per-hop DPoP check on /v1/retrieve
        assert (
            rag_client.post(
                "/v1/retrieve",
                headers={"Authorization": f"DPoP {elena_dpop_jwt}"},
                json={"query": "Project Chronos Helios Semiconductor"},
            ).status_code
            == 401
        )
        rag_dpop_proof = mint_dpop_proof(
            holder_key=dpop_key,
            htm="POST",
            htu="http://testserver/v1/retrieve",
            access_token=elena_dpop_jwt,
        )
        elena_rag_resp = rag_client.post(
            "/v1/retrieve",
            headers={"Authorization": f"DPoP {elena_dpop_jwt}", "DPoP": rag_dpop_proof},
            json={"query": "Project Chronos Helios Semiconductor"},
        )
        assert elena_rag_resp.status_code == 200
        elena_doc_ids = {r["document_id"] for r in elena_rag_resp.json()["results"]}
        assert doc_ma_id in elena_doc_ids and doc_scim_id in elena_doc_ids

        scim_resp = cp_client.post(
            "/scim/v2/Users",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={
                "schemas": [SCIM_USER_SCHEMA],
                "userName": scim_user_sub,
                "groups": [grp_scim],
                "active": True,
            },
        )
        assert scim_resp.status_code == 201

        with psycopg.connect(pg_rls_dsn) as check_conn, check_conn.cursor() as cur:
            cur.execute(
                """
                SELECT COUNT(*) FROM rebac_group_hierarchy
                WHERE tenant_id = %s AND parent_group = %s AND child_id = %s
                """,
                ("meridian-fin", grp_scim, scim_user_sub),
            )
            row = cur.fetchone()
            assert row is not None and int(row[0]) == 1

        # Analyst SAML carries ZERO direct groups; access comes strictly via Postgres SCIM ReBAC!
        analyst_saml = mint_saml(
            scim_user_sub,
            groups=(),
            scopes=("rag:read",),
            clearance=ClearanceLevel.CONFIDENTIAL,
            po_limit_usd=0,
        )
        analyst_tok = str(
            sso_client.post(
                "/v1/oauth/token",
                json={
                    "subject_token": analyst_saml,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:saml2",
                    "agent_id": "stageb-enterprise-worker",
                    "requested_scopes": ["rag:read"],
                },
            ).json()["access_token"]
        )
        analyst_rag_resp = rag_client.post(
            "/v1/retrieve",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            json={"query": "Apex Photonics Project Chronos Helios Semiconductor"},
        )
        assert analyst_rag_resp.status_code == 200
        analyst_doc_ids = {r["document_id"] for r in analyst_rag_resp.json()["results"]}
        assert doc_scim_id in analyst_doc_ids
        assert doc_ma_id not in analyst_doc_ids

        # 3. Licensed EnterpriseGraphRAGEngine + EnterpriseRunbookAutomator on live Postgres RLS
        vendor_lic_key = SigningKeyPair.generate_es256()
        lic_verifier = EnterpriseLicenseVerifier(vendor_public_jwk=vendor_lic_key.public_jwk)
        enterprise_license_jwt = mint_enterprise_entitlement_jwt(
            vendor_signing_key=vendor_lic_key,
            tenant_id="meridian-fin",
            features=["graph_rag", "automated_runbooks"],
        )
        enclave_broker = SSODelegationBroker(
            issuer=prod_settings.issuer_url,
            default_audience=prod_settings.audience,
            idp=saml_idp,
            agent_registry=agent_reg,
            revocation_store=shared_revocation,
            audit_ledger=pg_audit,
            signing_key=enclave_key,
        )

        elena_bearer_saml = mint_saml(
            "elena.vance",
            groups=(grp_ma, grp_scim),
            scopes=("rag:read", "erp:po:create", "admin:control_plane"),
            clearance=ClearanceLevel.TOP_SECRET_MA,
            po_limit_usd=45_000,
        )
        elena_bearer_tok = enclave_broker.exchange_token(
            TokenExchangeRequest(
                subject_token=elena_bearer_saml,
                subject_token_type="urn:ietf:params:oauth:token-type:saml2",
                agent_id="stageb-enterprise-worker",
                requested_scopes=["rag:read", "erp:po:create", "admin:control_plane"],
            )
        ).access_token

        graph_rag = EnterpriseGraphRAGEngine(
            license_verifier=lic_verifier,
            broker=enclave_broker,
            retrieval_store=pg_store,
            audit_ledger=pg_audit,
            min_evidence_score=0.015,
            max_hops=3,
        )
        graph_rag.index_edges(
            [
                KnowledgeGraphEdge(
                    tenant_id="meridian-fin",
                    source_entity="Apex Photonics",
                    relation="SETTLES_ESCROW_UNDER",
                    target_entity="Project Chronos",
                    provenance_document_id=doc_scim_id,
                ),
                KnowledgeGraphEdge(
                    tenant_id="meridian-fin",
                    source_entity="Project Chronos",
                    relation="ACQUIRES_TARGET",
                    target_entity="Helios Semiconductor",
                    provenance_document_id=doc_ma_id,
                ),
            ]
        )

        md_graph = graph_rag.query_with_graph_and_abstention(
            license_jwt=enterprise_license_jwt,
            bearer_token=elena_bearer_tok,
            query="Apex Photonics Project Chronos Helios Semiconductor",
            seed_entity="Apex Photonics",
        )
        assert md_graph.abstained is False
        assert [p.target_entity for p in md_graph.traversed_paths] == [
            "Project Chronos",
            "Helios Semiconductor",
        ]

        analyst_graph = graph_rag.query_with_graph_and_abstention(
            license_jwt=enterprise_license_jwt,
            bearer_token=analyst_tok,
            query="Apex Photonics Project Chronos Helios Semiconductor",
            seed_entity="Apex Photonics",
        )
        assert analyst_graph.abstained is False
        assert [p.target_entity for p in analyst_graph.traversed_paths] == ["Project Chronos"]

        runbook_automator = EnterpriseRunbookAutomator(
            license_verifier=lic_verifier,
            broker=enclave_broker,
            audit_ledger=pg_audit,
        )

        def _wrap_testclient(tc: TestClient, base: str) -> httpx.Client:
            def _dispatch(req: httpx.Request) -> httpx.Response:
                r = tc.request(req.method, req.url.path, content=req.content)
                return httpx.Response(r.status_code, text=r.text)

            return httpx.Client(transport=httpx.MockTransport(_dispatch), base_url=base)

        probe_report = runbook_automator.execute_vpc_gameday_probes(
            license_jwt=enterprise_license_jwt,
            bearer_token=admin_tok,
            protected_routes_by_service={
                "sso-delegation-broker": (
                    _wrap_testclient(sso_client, "http://sso"),
                    "POST",
                    "/v1/keys/rotate",
                ),
                "secure-rag-engine": (
                    _wrap_testclient(rag_client, "http://rag"),
                    "POST",
                    "/v1/retrieve",
                ),
                "finops-telemetry": (
                    _wrap_testclient(finops_client, "http://finops"),
                    "GET",
                    "/v1/finops/roi/meridian-fin",
                ),
                "admin-control-plane": (
                    _wrap_testclient(cp_client, "http://cp"),
                    "GET",
                    "/v1/admin/config",
                ),
            },
        )
        assert probe_report.all_invariants_passed is True
        assert len(probe_report.outcomes) == 4

        quarantine_receipt = runbook_automator.execute_compromised_agent_quarantine(
            license_jwt=enterprise_license_jwt,
            bearer_token=admin_tok,
            target_agent_id="stageb-quarantine-target",
            incident_id="INC-STAGEB-900",
        )
        assert quarantine_receipt.succeeded is True

        rollover_receipt = runbook_automator.execute_zero_downtime_key_rollover(
            license_jwt=enterprise_license_jwt,
            bearer_token=admin_tok,
        )
        assert rollover_receipt.succeeded is True

        # 4. FailoverChatBackend (cloud failure -> local GGUF) behind DeterministicPIIProxy (UUID)
        raw_ssn = "123-45-6789"
        raw_email = "elena.vance@meridian.fin"
        captured_gguf_prompts: list[str] = []

        def _gguf_mock_handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            prompt_str = str(body.get("prompt", ""))
            captured_gguf_prompts.append(prompt_str)
            assert raw_ssn not in prompt_str
            assert raw_email not in prompt_str
            return httpx.Response(200, json={"content": f"Local GGUF verified -> {prompt_str}"})

        gguf_local = LlamaCppGGUFAdapter(
            server_url="http://llamacpp-edge.meridian.internal:8080",
            quantization_tag="Q4_K_M",
            transport=httpx.MockTransport(_gguf_mock_handler),
        )
        failover_sli = SLIRegistry()
        failover_llm = FailoverChatBackend(
            primary_cloud=_OutageCloudChatBackend(),
            local_fallback=gguf_local,
            local_fallback_model="qwen2.5-8b-q4_k_m.gguf",
            sli_registry=failover_sli,
        )
        pii_proxy = DeterministicPIIProxy(
            broker=enclave_broker,
            vault=EnvelopeEncryptedPIIVault(),
            upstream_llm=failover_llm,
            audit_ledger=pg_audit,
            sli_registry=failover_sli,
        )

        masked_preview, uuid_surrogates = pii_proxy.mask_messages(
            session_id="sess-stageb-uuid-tool",
            messages=[ChatMessage(role="user", content=f"SSN {raw_ssn} contact {raw_email}")],
            tenant_id="meridian-fin",
            human_subject="elena.vance",
            actor_id="spiffe://meridian.fin/agent/stageb-enterprise-worker",
            jti="jti-preview-uuid",
            surrogate_format="uuid",
        )
        assert len(uuid_surrogates) == 2
        for u_tok in uuid_surrogates:
            assert str(uuid.UUID(u_tok)) == u_tok
        assert raw_ssn not in masked_preview[0]["content"]

        chat_out = pii_proxy.complete_sync(
            bearer_token=elena_bearer_tok,
            req=ChatCompletionRequest(
                model="gpt-5-enterprise",
                session_id="sess-stageb-uuid-tool",
                surrogate_format="uuid",
                messages=[
                    ChatMessage(
                        role="user",
                        content=f"Escrow tax ID {raw_ssn} and notify {raw_email}",
                    )
                ],
                tool_calls_to_rehydrate=[
                    ToolCallFunctionSpec(
                        name="sap_create_purchase_order",
                        arguments_json=json.dumps(
                            {
                                "tax_ref": uuid_surrogates[0],
                                "requester_contact": uuid_surrogates[1],
                            }
                        ),
                    )
                ],
            ),
        )
        assistant_msg = str(chat_out["choices"][0]["message"]["content"])
        assert raw_ssn in assistant_msg and raw_email in assistant_msg
        assert len(captured_gguf_prompts) == 1
        rehydrated_args = chat_out["aegis_pii_receipt"]["rehydrated_tool_calls"][0]["arguments"]
        assert {rehydrated_args["tax_ref"], rehydrated_args["requester_contact"]} == {
            raw_ssn,
            raw_email,
        }

        # 5. OracleERPConnectorAdapter on MCPERPBridgeServer + Microsoft Teams HMAC Approval Gate
        mcp_bridge = MCPERPBridgeServer(
            broker=enclave_broker,
            soap_transport=DirectInProcessSOAPTransport(LegacySAPSoapTwin()),
            audit_ledger=pg_audit,
            durable_outbox_path=tmp_path / "stageb_mcp_outbox.sqlite3",
        )
        oracle_adapter = OracleERPConnectorAdapter()
        mcp_bridge.register_compiled_tools(
            OracleERPConnectorAdapter.tool_definitions(),
            handler=oracle_adapter.invoke,
            required_scopes=("erp:po:create",),
        )
        mcp_client = TestClient(create_mcp_erp_app(mcp_bridge))

        ora_sup_resp = mcp_client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {elena_bearer_tok}"},
            json={
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "oracle_get_supplier",
                    "arguments": {"supplier_id": "ORA-SUP-100"},
                },
            },
        )
        assert ora_sup_resp.status_code == 200
        assert ora_sup_resp.json()["result"]["isError"] is False
        assert (
            ora_sup_resp.json()["result"]["structuredContent"]["supplier_name"]
            == "Apex Precision Photonics"
        )

        ora_req_resp = mcp_client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {elena_bearer_tok}"},
            json={
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "oracle_create_purchase_requisition",
                    "arguments": {
                        "supplier_id": "ORA-SUP-100",
                        "description": "Optical lithography mirrors",
                        "amount_usd": 18_500.0,
                        "idempotency_key": "ora-idem-stageb-1",
                    },
                },
            },
        )
        assert ora_req_resp.status_code == 200
        ora_req_content = ora_req_resp.json()["result"]["structuredContent"]
        assert ora_req_content["is_error"] is False
        assert ora_req_content["requisition_number"] == "REQ-700001"

        teams_secret_b64 = base64.b64encode(b"stageb_teams_hmac_secret_32bytes").decode("ascii")
        approval_gate = DurableApprovalGate(
            db_path=tmp_path / "stageb_temporal_gate.sqlite3",
            broker=enclave_broker,
            mcp_bridge=mcp_bridge,
            audit_ledger=pg_audit,
            teams_hmac_secret_b64=teams_secret_b64,
        )
        gate_client = TestClient(create_approval_gate_app(approval_gate))

        po_submit_resp = gate_client.post(
            "/v1/approvals/po",
            headers={"Authorization": f"Bearer {elena_bearer_tok}"},
            json={
                "vendor_id": "0000100450",
                "company_code": "1000",
                "description": "Redundant HSM cluster appliances",
                "amount_usd": 92_500.0,
            },
        )
        assert po_submit_resp.status_code == 200
        assert po_submit_resp.json()["status"] == "AWAITING_APPROVAL"
        workflow_id = str(po_submit_resp.json()["workflow_id"])

        cfo_saml = mint_saml(
            "cfo.executive",
            groups=("exec_committee",),
            scopes=("erp:po:create", "erp:po:approve"),
            clearance=ClearanceLevel.TOP_SECRET_MA,
            po_limit_usd=500_000,
        )
        teams_raw = (
            TeamsDecisionPayload(
                workflow_id=workflow_id,
                action="approve",
                approver_subject_token=cfo_saml,
                approver_token_type="urn:ietf:params:oauth:token-type:saml2",
                comment="Approved via Microsoft Teams Adaptive Card",
                timestamp_epoch=int(time.time()),
            )
            .model_dump_json()
            .encode("utf-8")
        )
        teams_hmac_hdr = sign_teams_webhook_hmac(
            shared_secret_b64=teams_secret_b64,
            raw_body=teams_raw,
        )
        teams_approve_resp = gate_client.post(
            "/v1/webhooks/teams/interactive",
            headers={"Authorization": teams_hmac_hdr, "Content-Type": "application/json"},
            content=teams_raw,
        )
        assert teams_approve_resp.status_code == 200
        assert teams_approve_resp.json()["status"] == "APPROVED_EXECUTED"
        assert str(teams_approve_resp.json()["sap_po_number"]).startswith("4500")

        # 6. FinOps telemetry, UsageBasedBillingMeter, SilentFailureHealthMonitor & Discovery -> SOW
        assert (
            finops_client.post(
                "/v1/finops/billing/commits",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"tenant_id": "meridian-fin", "prepaid_commit_usd": 6.0},
            ).status_code
            == 200
        )
        finops_ev = GenAITelemetryEvent(
            event_id="ev-stageb-sys-1",
            trace_id="trace-stageb-sys-1",
            tenant_id="meridian-fin",
            cost_center="CORP_DEV",
            workflow_type="ma_diligence_memo",
            human_subject="elena.vance",
            actor_spiffe_id="spiffe://meridian.fin/agent/stageb-enterprise-worker",
            model_id="gpt-5-enterprise",
            uncached_input_tokens=500_000,
            output_tokens=500_000,
            outcome="VERIFIED_RESOLVED",
        )
        ev_ingested = finops_client.post(
            "/v1/finops/events",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json=finops_ev.model_dump(mode="json"),
        )
        assert ev_ingested.status_code == 200
        assert ev_ingested.json()["attributed_cost_usd"] == 10.0

        invoice_http = finops_client.get(
            "/v1/finops/billing/invoice/meridian-fin",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert invoice_http.status_code == 200
        assert invoice_http.json()["prepaid_drawdown_usd"] == 6.0
        assert invoice_http.json()["overage_due_usd"] == 4.0
        assert len(invoice_http.json()["webhook_hmac_sha256"]) == 64

        meter = UsageBasedBillingMeter()
        meter.configure_prepaid_commit("meridian-fin", 6.0)
        assert (
            meter.record_billable_usage(
                event_id="ev-stageb-meter-1",
                tenant_id="meridian-fin",
                cost_center="CORP_DEV",
                total_tokens=1_000_000,
                computed_cost_usd=10.0,
                verified_resolved=True,
            )
            is True
        )
        assert (
            meter.record_billable_usage(
                event_id="ev-stageb-meter-1",
                tenant_id="meridian-fin",
                cost_center="CORP_DEV",
                total_tokens=1_000_000,
                computed_cost_usd=10.0,
                verified_resolved=True,
            )
            is False
        )
        signed_wh = meter.build_signed_billing_webhook_payload("meridian-fin")
        assert str(signed_wh["signature_header"]).startswith("sha256=")

        health_mon = SilentFailureHealthMonitor(min_samples=5)
        for _ in range(5):
            finops_client.post(
                "/v1/finops/health/signals",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={
                    "tenant_id": "meridian-fin",
                    "citation_ungrounded": True,
                    "rag_empty_or_abstained": True,
                },
            )
            health_mon.record_signal(
                QualitySignalSample(
                    tenant_id="meridian-fin",
                    citation_ungrounded=True,
                    rag_empty_or_abstained=True,
                )
            )
        direct_alerts = health_mon.evaluate_alerts("meridian-fin")
        assert {a.signal_type for a in direct_alerts} == {
            "EMPTY_OR_ABSTAINED_RAG_SPIKE",
            "UNGROUNDED_CITATION_SPIKE",
        }
        alerts_http = finops_client.get(
            "/v1/finops/health/alerts/meridian-fin",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert alerts_http.status_code == 200
        assert len(alerts_http.json()) >= 2

        discovery = StakeholderDiscoverySession().synthesize(
            client_name="Meridian Global Financial",
            interviews=[
                StakeholderInterviewResponse(
                    role="CISO",
                    stakeholder_name="Sara Patel",
                    mandates_airgap_zero_egress=True,
                    max_acceptable_autonomous_usd=50_000.0,
                ),
                StakeholderInterviewResponse(
                    role="CFO",
                    stakeholder_name="Victor Sterling",
                    prefers_public_saas_llm_for_cost=True,
                ),
                StakeholderInterviewResponse(
                    role="OPS_LEAD",
                    stakeholder_name="Priya Nair",
                    desired_autonomous_write_usd=150_000.0,
                    raw_executive_ask=(
                        "Replace 100% of every legacy procurement review and fine-tune a 70B model"
                    ),
                ),
            ],
            compliance_regimes=["SOC2", "PCI_DSS", "SEC_FINRA_MNPI"],
            legacy_sources=["SAP_SOAP", "ORACLE_ERP", "SCANNED_PDFS"],
            peak_concurrent_users=300,
            corpus_document_count=75_000,
        )
        issue_codes = {c.issue_code for c in discovery.contradictions}
        assert "CISO_AIRGAP_VS_CFO_PUBLIC_SAAS" in issue_codes
        assert "AUTONOMOUS_AUTHORITY_CEILING_CLASH" in issue_codes
        assert discovery.synthesized_intake.autonomous_write_max_usd == 50_000.0

        sow_pkg = ArchitectureScoperEngine().generate_sow(discovery.synthesized_intake)
        valid_mermaid, mermaid_reason = validate_mermaid_flowchart_syntax(
            sow_pkg.mermaid_architecture_diagram
        )
        assert valid_mermaid is True, mermaid_reason
        assert len(sow_pkg.four_week_plan) == 4
        assert "system-security-plan" in sow_pkg.oscal_ssp_json
        assert "Meridian Global Financial" in sow_pkg.sow_markdown
    finally:
        if prev_wal_dir is None:
            os.environ.pop("AEGIS_WAL_DIR", None)
        else:
            os.environ["AEGIS_WAL_DIR"] = prev_wal_dir

        with pg_store._pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "DELETE FROM rag_chunks WHERE document_id = ANY(%s)",
                ([doc_ma_id, doc_scim_id],),
            )
            cur.execute(
                "DELETE FROM rebac_tuples WHERE object_id = ANY(%s)",
                ([doc_ma_id, doc_scim_id],),
            )
            cur.execute(
                "DELETE FROM rebac_group_hierarchy WHERE parent_group = ANY(%s) OR child_id = %s",
                ([grp_ma, grp_scim], scim_user_sub),
            )
        pg_store._pool.close()
        pg_audit._pool.close()


def _allocate_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        addr = sock.getsockname()
        return int(addr[1])


def test_system_live_typescript_portal_sdk_against_uvicorn_tcp(
    pg_rls_dsn: str,
    tmp_path: Path,
) -> None:
    """Boot a real localhost TCP uvicorn server and run live Node TypeScript SDK E2E suite."""
    pg_store = PostgresRLSRetrievalStore(
        dsn=pg_rls_dsn,
        embedder=DeterministicFinancialEmbedder(),
    )
    pg_store.apply_migrations()

    _idp_key, saml_idp, mint_saml = _build_saml_idp_and_minter()
    agent_reg = _system_agents()
    shared_redis = InMemoryRedisDouble()
    enclave_key = SigningKeyPair.generate_es256()

    prod_settings = AegisServiceSettings(
        demo_twin_enabled=False,
        postgres_dsn=pg_rls_dsn,
        redis_url="redis://unused:6379/0",
        jwt_signing_private_key_pem=enclave_key.private_pem.decode("utf-8"),
    )

    prev_wal_dir = os.environ.get("AEGIS_WAL_DIR")
    os.environ["AEGIS_WAL_DIR"] = str(tmp_path)
    try:
        sso_app = create_service_app_from_env(
            "sso-delegation-broker",
            settings_override=prod_settings,
            redis_client_override=shared_redis,
            idp_override=saml_idp,
            agent_registry_override=agent_reg,
        )
        cp_app = create_service_app_from_env(
            "admin-control-plane",
            settings_override=prod_settings,
            redis_client_override=shared_redis,
            idp_override=saml_idp,
            agent_registry_override=agent_reg,
        )

        admin_saml = mint_saml(
            "sara.patel",
            groups=("platform_admins",),
            scopes=("admin:control_plane", "admin:prompts:write", "admin:traces:read", "rag:read"),
            clearance=ClearanceLevel.TOP_SECRET_MA,
            po_limit_usd=100_000,
        )
        tok_resp = TestClient(sso_app).post(
            "/v1/oauth/token",
            json={
                "subject_token": admin_saml,
                "subject_token_type": "urn:ietf:params:oauth:token-type:saml2",
                "agent_id": "stageb-enterprise-worker",
                "requested_scopes": [
                    "admin:control_plane",
                    "admin:prompts:write",
                    "admin:traces:read",
                ],
            },
        )
        assert tok_resp.status_code == 200
        live_admin_jwt = str(tok_resp.json()["access_token"])

        port = _allocate_free_tcp_port()
        base_url = f"http://127.0.0.1:{port}"
        server = uvicorn.Server(
            uvicorn.Config(cp_app, host="127.0.0.1", port=port, log_level="error")
        )
        server_thread = threading.Thread(target=server.run, name="aegis-live-cp-uvicorn", daemon=True)
        server_thread.start()
        try:
            ready = False
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                try:
                    resp = httpx.get(f"{base_url}/healthz", timeout=0.5)
                    if resp.status_code == 200:
                        ready = True
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.05)
            assert ready is True, f"Timed out waiting for uvicorn /healthz at {base_url}"

            node_bin = shutil.which("node") or "/opt/homebrew/bin/node"
            ts_script = REPO_ROOT / "apps" / "admin_portal" / "src" / "verify_live_e2e.ts"
            child_env = {
                **os.environ,
                "AEGIS_LIVE_PORTAL_URL": base_url,
                "AEGIS_LIVE_ADMIN_JWT": live_admin_jwt,
            }
            proc = subprocess.run(
                [node_bin, "--experimental-strip-types", str(ts_script)],
                cwd=str(REPO_ROOT),
                env=child_env,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            assert proc.returncode == 0, (
                f"Live TS E2E exited with {proc.returncode}:\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
            assert "[PASS] Live TypeScript <-> FastAPI E2E verified" in proc.stdout
        finally:
            server.should_exit = True
            server_thread.join(timeout=5.0)
    finally:
        if prev_wal_dir is None:
            os.environ.pop("AEGIS_WAL_DIR", None)
        else:
            os.environ["AEGIS_WAL_DIR"] = prev_wal_dir
        pg_store._pool.close()
