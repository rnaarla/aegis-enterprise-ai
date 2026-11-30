"""Integration tests for Stage 1 + Stage B HTTP Transports, Per-Hop DPoP, SCIM RLS & Billing."""

from __future__ import annotations

import base64
import time
from pathlib import Path

import pytest
from enterprise_twin.soap_erp_mock.sap_soap_server import LegacySAPSoapTwin
from fastapi.testclient import TestClient

from admin_control_plane.app import create_admin_control_plane_app
from admin_control_plane.portal_api import ControlPlaneService
from admin_control_plane.scim_directory import SCIM_PATCH_SCHEMA, SCIM_USER_SCHEMA
from aegis_core.audit import InMemoryAuditLedger
from aegis_core.crypto import (
    SigningKeyPair,
    compute_jwk_thumbprint_from_public_jwk,
)
from aegis_core.models import (
    AgentManifest,
    ClearanceLevel,
    DocumentChunk,
    DocumentClassification,
    HistoricalSupportTicket,
    HumanPrincipal,
    ReBACTuple,
    TokenExchangeRequest,
)
from aegis_core.telemetry import AegisTelemetry
from finops_telemetry.engine import FinOpsTelemetryEngine, GenAITelemetryEvent, create_finops_app
from mcp_erp_bridge.app import create_mcp_erp_app
from mcp_erp_bridge.bridge import DirectInProcessSOAPTransport, MCPERPBridgeServer
from secure_rag_engine.app import create_rag_app
from secure_rag_engine.embeddings import DeterministicFinancialEmbedder
from secure_rag_engine.engine import SecureRAGEngine
from secure_rag_engine.store import PostgresRLSRetrievalStore
from shadow_replay_harness.harness import ShadowReplayHarness
from sso_delegation_broker.broker import SSODelegationBroker
from sso_delegation_broker.dpop_ssf import mint_dpop_proof
from sso_delegation_broker.revocation import InMemoryRevocationStore
from sso_delegation_broker.saml_provider import (
    SAML2XMLDSigIdentityProvider,
    mint_xmldsig_saml2_assertion,
)
from temporal_approval_gate.app import create_approval_gate_app
from temporal_approval_gate.gate import DurableApprovalGate
from temporal_approval_gate.teams_and_temporal import TeamsDecisionPayload, sign_teams_webhook_hmac

pytestmark = pytest.mark.integration


class _Reg:
    def __init__(self, agents: list[AgentManifest]) -> None:
        self._a = {a.agent_id: a for a in agents}

    def get_agent(self, agent_id: str) -> AgentManifest | None:
        return self._a.get(agent_id)


def test_per_hop_dpop_scim_postgres_rls_teams_webhook_and_finops_billing(
    pg_rls_dsn: str,
    tmp_path: Path,
) -> None:
    idp_key = SigningKeyPair.generate_es256()
    sp = SAML2XMLDSigIdentityProvider(
        expected_issuer="https://idp.meridian.fin",
        sp_audience="aegis",
        sp_recipient_acs_url="https://sp.meridian.fin/acs",
        idp_public_key_pem=idp_key.public_pem,
    )
    agents = [
        AgentManifest(
            agent_id="dpop-worker",
            spiffe_id="spiffe://meridian.fin/agent/dpop-worker",
            display_name="DPoP Worker",
            allowed_scopes=("rag:read", "erp:po:create", "admin:control_plane"),
            max_clearance=ClearanceLevel.TOP_SECRET_MA,
            max_ttl_seconds=300,
            owner_team="SECURITY",
        ),
        AgentManifest(
            agent_id="meridian-temporal-approver",
            spiffe_id="spiffe://meridian.fin/agent/temporal-approver",
            display_name="Temporal Approver",
            allowed_scopes=("erp:po:create", "erp:po:approve"),
            max_clearance=ClearanceLevel.TOP_SECRET_MA,
            max_ttl_seconds=300,
            owner_team="FINANCE",
        ),
    ]
    revocation = InMemoryRevocationStore()
    ledger = InMemoryAuditLedger()
    broker = SSODelegationBroker(
        idp=sp,
        agent_registry=_Reg(agents),
        revocation_store=revocation,
        audit_ledger=ledger,
    )

    def _mint_saml(sub: str, groups: tuple[str, ...], scopes: tuple[str, ...], limit: int) -> str:
        return mint_xmldsig_saml2_assertion(
            idp_signing_key=idp_key,
            issuer="https://idp.meridian.fin",
            sp_audience="aegis",
            sp_recipient_acs_url="https://sp.meridian.fin/acs",
            principal=HumanPrincipal(
                tenant_id="meridian-fin",
                subject_id=sub,
                email=f"{sub}@meridian.fin",
                display_name=sub,
                department="FINANCE",
                groups=groups,
                scopes=scopes,
                clearance=ClearanceLevel.CONFIDENTIAL,
                po_approval_limit_usd=limit,
                auth_method="saml2",
                upstream_session_id=f"sess-{sub}",
            ),
        )

    store = PostgresRLSRetrievalStore(
        dsn=pg_rls_dsn, embedder=DeterministicFinancialEmbedder(dim=64)
    )
    store.apply_migrations()
    doc_id = "doc-stageb-scim-ephemeral"
    try:
        store.ingest_chunks(
            [
                DocumentChunk(
                    chunk_id="chk-stageb-scim-1",
                    document_id=doc_id,
                    tenant_id="meridian-fin",
                    title="SCIM Treasury Playbook",
                    source_uri="kb://scim-treasury",
                    source_system="policy_kb",
                    page_or_record_ref="p1",
                    classification=DocumentClassification.CONFIDENTIAL,
                    clearance_required=ClearanceLevel.CONFIDENTIAL,
                    content="Treasury SCIM liquidity settlement buffer protocol",
                    department_owner="FINANCE",
                )
            ],
            [
                ReBACTuple(
                    tenant_id="meridian-fin",
                    object_id=doc_id,
                    relation="viewer",
                    subject_type="group",
                    subject_id="scim_treasury_grp",
                )
            ],
        )

        # 1. Per-hop DPoP sender-constrained verification on RAG & MCP HTTP transports
        dpop_key = SigningKeyPair.generate_es256()
        jkt = compute_jwk_thumbprint_from_public_jwk(dpop_key.public_jwk)
        admin_saml = _mint_saml(
            "scim.admin",
            ("scim_treasury_grp",),
            ("rag:read", "erp:po:create", "admin:control_plane"),
            40_000,
        )
        dpop_exchange = broker.exchange_token(
            TokenExchangeRequest(
                subject_token=admin_saml,
                subject_token_type="urn:ietf:params:oauth:token-type:saml2",
                agent_id="dpop-worker",
                requested_scopes=["rag:read", "erp:po:create", "admin:control_plane"],
                dpop_jkt=jkt,
            )
        )
        bound_jwt = dpop_exchange.access_token

        rag_app = create_rag_app(SecureRAGEngine(broker=broker, store=store, audit_ledger=ledger))
        rag_client = TestClient(rag_app)

        # Missing DPoP header on a DPoP-bound token MUST be rejected at /v1/retrieve
        missing_dpop = rag_client.post(
            "/v1/retrieve",
            headers={"Authorization": f"DPoP {bound_jwt}"},
            json={"query": "Treasury SCIM liquidity settlement"},
        )
        assert missing_dpop.status_code == 401

        valid_proof = mint_dpop_proof(
            holder_key=dpop_key,
            htm="POST",
            htu="http://testserver/v1/retrieve",
            access_token=bound_jwt,
        )
        ok_dpop = rag_client.post(
            "/v1/retrieve",
            headers={"Authorization": f"DPoP {bound_jwt}", "DPoP": valid_proof},
            json={"query": "Treasury SCIM liquidity settlement", "department_filter": "FINANCE"},
        )
        assert ok_dpop.status_code == 200
        assert any(r["document_id"] == doc_id for r in ok_dpop.json()["results"])

        # Per-hop DPoP on /mcp
        mcp_srv = MCPERPBridgeServer(
            broker=broker,
            soap_transport=DirectInProcessSOAPTransport(LegacySAPSoapTwin()),
            audit_ledger=ledger,
        )
        mcp_client = TestClient(create_mcp_erp_app(mcp_srv))
        mcp_proof = mint_dpop_proof(
            holder_key=dpop_key,
            htm="POST",
            htu="http://testserver/mcp",
            access_token=bound_jwt,
        )
        mcp_ok = mcp_client.post(
            "/mcp",
            headers={"Authorization": f"DPoP {bound_jwt}", "DPoP": mcp_proof},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "sap_get_vendor_status",
                    "arguments": {"vendor_id": "0000100450"},
                },
            },
        )
        assert mcp_ok.status_code == 200
        assert mcp_ok.json()["result"]["isError"] is False

        # 2. SCIM /scim/v2/Users + PostgreSQL ReBAC write-through + Revocation + Self-Serve Config
        finops = FinOpsTelemetryEngine(db_path=tmp_path / "finops.db")
        cp_wal = tmp_path / "cp_state.db"
        cp_svc = ControlPlaneService(
            broker=broker,
            replay_harness=ShadowReplayHarness(),
            golden_tickets=[
                HistoricalSupportTicket(
                    ticket_id="t1",
                    created_at_iso="2026-01-15T10:00:00Z",
                    category="po_auto_create_under_50k",
                    requester_role="procurement_specialist",
                    messy_user_message="Create PO vendor 0000100450 USD 500",
                    world_state_at_t0={"vendor_blocked": False},
                    mutated_state_today={"vendor_blocked": False},
                    expected_tool_name="sap_create_purchase_order",
                )
            ],
            finops_engine=finops,
            telemetry=AegisTelemetry("cp-test"),
            audit_ledger=ledger,
            db_path=cp_wal,
            directory_store=store,
            revocation_store=revocation,
        )
        cp_client = TestClient(create_admin_control_plane_app(cp_svc))

        plain_admin_tok = broker.exchange_token(
            TokenExchangeRequest(
                subject_token=_mint_saml(
                    "it.director",
                    ("admins",),
                    ("admin:control_plane",),
                    0,
                ),
                subject_token_type="urn:ietf:params:oauth:token-type:saml2",
                agent_id="dpop-worker",
                requested_scopes=["admin:control_plane"],
            )
        ).access_token

        create_u = cp_client.post(
            "/scim/v2/Users",
            headers={"Authorization": f"Bearer {plain_admin_tok}"},
            json={
                "schemas": [SCIM_USER_SCHEMA],
                "userName": "temp.contractor",
                "groups": ["scim_treasury_grp"],
            },
        )
        assert create_u.status_code == 201
        uid = create_u.json()["id"]

        # Contractor receives a delegated token, then gets deactivated via SCIM PATCH
        contractor_tok = broker.exchange_token(
            TokenExchangeRequest(
                subject_token=_mint_saml("temp.contractor", (), ("rag:read",), 0),
                subject_token_type="urn:ietf:params:oauth:token-type:saml2",
                agent_id="dpop-worker",
                requested_scopes=["rag:read"],
            )
        ).access_token
        assert (
            rag_client.post(
                "/v1/retrieve",
                headers={"Authorization": f"Bearer {contractor_tok}"},
                json={"query": "Treasury SCIM liquidity settlement"},
            ).status_code
            == 200
        )

        patch_u = cp_client.patch(
            f"/scim/v2/Users/{uid}",
            headers={"Authorization": f"Bearer {plain_admin_tok}"},
            json={
                "schemas": [SCIM_PATCH_SCHEMA],
                "Operations": [{"op": "Replace", "path": "active", "value": False}],
            },
        )
        assert patch_u.status_code == 200
        assert (
            rag_client.post(
                "/v1/retrieve",
                headers={"Authorization": f"Bearer {contractor_tok}"},
                json={"query": "Treasury SCIM liquidity settlement"},
            ).status_code
            == 401
        )

        # Self-serve runtime config PUT + GET
        put_cfg = cp_client.put(
            "/v1/admin/config",
            headers={"Authorization": f"Bearer {plain_admin_tok}"},
            json={
                "llm_temperature": 0.2,
                "rag_min_relevance_score": 0.35,
                "autonomous_po_ceiling_usd": 30_000.0,
                "canary_max_error_rate": 0.03,
                "enable_local_failover": True,
                "enable_uuid_pii_surrogates": True,
            },
        )
        assert put_cfg.status_code == 200
        assert put_cfg.json()["autonomous_po_ceiling_usd"] == 30_000.0
        assert (
            cp_client.get(
                "/v1/admin/config", headers={"Authorization": f"Bearer {plain_admin_tok}"}
            ).json()["rag_min_relevance_score"]
            == 0.35
        )

        # 3. Microsoft Teams Interactive Webhook Approval Gate end-to-end
        teams_secret = base64.b64encode(b"meridian_teams_webhook_32b_key!!").decode("ascii")
        gate = DurableApprovalGate(
            db_path=tmp_path / "gate.db",
            broker=broker,
            mcp_bridge=mcp_srv,
            audit_ledger=ledger,
            teams_hmac_secret_b64=teams_secret,
        )
        gate_client = TestClient(create_approval_gate_app(gate))
        req_tok = broker.exchange_token(
            TokenExchangeRequest(
                subject_token=_mint_saml("po.requester", ("ops",), ("erp:po:create",), 10_000),
                subject_token_type="urn:ietf:params:oauth:token-type:saml2",
                agent_id="dpop-worker",
                requested_scopes=["erp:po:create"],
            )
        ).access_token
        sub_po = gate_client.post(
            "/v1/approvals/po",
            headers={"Authorization": f"Bearer {req_tok}"},
            json={
                "vendor_id": "0000100450",
                "company_code": "1000",
                "description": "Data center switchgear",
                "amount_usd": 85_000.0,
            },
        )
        assert sub_po.status_code == 200
        wf_id = sub_po.json()["workflow_id"]

        cfo_saml = _mint_saml(
            "cfo.approver",
            ("exec",),
            ("erp:po:create", "erp:po:approve"),
            500_000,
        )
        teams_payload = TeamsDecisionPayload(
            workflow_id=wf_id,
            action="approve",
            approver_subject_token=cfo_saml,
            approver_token_type="urn:ietf:params:oauth:token-type:saml2",
            comment="Approved via Microsoft Teams Adaptive Card",
            timestamp_epoch=int(time.time()),
        ).model_dump_json().encode("utf-8")
        teams_hdr = sign_teams_webhook_hmac(shared_secret_b64=teams_secret, raw_body=teams_payload)
        teams_resp = gate_client.post(
            "/v1/webhooks/teams/interactive",
            headers={"Authorization": teams_hdr, "Content-Type": "application/json"},
            content=teams_payload,
        )
        assert teams_resp.status_code == 200
        assert teams_resp.json()["status"] == "APPROVED_EXECUTED"
        assert (
            gate_client.post("/v1/webhooks/teams/interactive", content=teams_payload).status_code
            == 401
        )
        assert (
            gate_client.post(
                "/v1/webhooks/teams/interactive",
                headers={"Authorization": "HMAC invalid"},
                content=teams_payload,
            ).status_code
            == 401
        )

        # 4. FinOps Silent Health & Billing Invoice HTTP endpoints
        finops_client = TestClient(create_finops_app(finops, broker))
        assert (
            finops_client.post(
                "/v1/finops/health/signals",
                headers={"Authorization": f"Bearer {plain_admin_tok}"},
                json={"tenant_id": "meridian-fin", "citation_ungrounded": True},
            ).status_code
            == 200
        )
        assert (
            finops_client.get(
                "/v1/finops/health/alerts/meridian-fin",
                headers={"Authorization": f"Bearer {plain_admin_tok}"},
            ).status_code
            == 200
        )
        finops_client.post(
            "/v1/finops/billing/commits",
            headers={"Authorization": f"Bearer {plain_admin_tok}"},
            json={"tenant_id": "meridian-fin", "prepaid_commit_usd": 5.0},
        )
        finops_client.post(
            "/v1/finops/events",
            headers={"Authorization": f"Bearer {plain_admin_tok}"},
            json=GenAITelemetryEvent(
                event_id="ev-http-1",
                trace_id="trace-http-1",
                tenant_id="meridian-fin",
                cost_center="FINANCE",
                workflow_type="ma_diligence_memo",
                human_subject="it.director",
                actor_spiffe_id="spiffe://meridian.fin/agent/dpop-worker",
                model_id="gpt-5-enterprise",
                uncached_input_tokens=500_000,
                output_tokens=500_000,
                outcome="HUMAN_ESCALATED",
            ).model_dump(mode="json"),
        )
        inv_resp = finops_client.get(
            "/v1/finops/billing/invoice/meridian-fin",
            headers={"Authorization": f"Bearer {plain_admin_tok}"},
        )
        assert inv_resp.status_code == 200
        assert inv_resp.json()["prepaid_drawdown_usd"] == 5.0
        assert inv_resp.json()["overage_due_usd"] == 5.0
    finally:
        # Clean up ephemeral test rows so shared `pg_rls_dsn` fixture stays pristine
        with store._pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute("DELETE FROM rag_chunks WHERE document_id = %s", (doc_id,))
            cur.execute("DELETE FROM rebac_tuples WHERE object_id = %s", (doc_id,))
            cur.execute(
                "DELETE FROM rebac_group_hierarchy WHERE parent_group = 'scim_treasury_grp'"
            )
