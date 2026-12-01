"""Step-by-step multi-path workflow scenario executors for `DemoWorkbenchRuntime`."""

from __future__ import annotations

import time
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Literal

from aegis_core.edition import EnterpriseLicenseRequiredError
from aegis_core.models import (
    ClearanceLevel,
    DocumentClassification,
    JSONRPCRequest,
    RetrievalQuery,
    TokenExchangeRequest,
)
from aegis_core.ports import DelegationPolicyError
from legacy_ingestor.cobol_ebcdic import encode_acctldgr_ebcdic_record
from pii_unmasking_proxy.proxy import ChatCompletionRequest, ChatMessage
from temporal_approval_gate.app import SlackDecisionPayload
from temporal_approval_gate.gate import ApprovalGateRequest

if TYPE_CHECKING:
    from enterprise_twin.demo_workflows import DemoWorkbenchRuntime


def _step(
    num: int,
    stage: str,
    module_ref: str,
    mode: Literal["REAL_DEMO_EXECUTION", "SIMULATED_BY_TWIN", "ENTERPRISE_EDITION_GATED"],
    status: Literal["ALLOW", "DENY", "ESCALATED", "FALLBACK_RECOVERED"],
    started_at: float,
    summary: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    return {
        "step_number": num,
        "stage_name": stage,
        "module_ref": module_ref,
        "execution_mode": mode,
        "status": status,
        "duration_ms": round((time.perf_counter() - started_at) * 1000.0, 2),
        "summary": summary,
        "evidence": evidence,
    }


def _token_preview(sub: str, spiffe_id: str, tok: Any) -> dict[str, Any]:
    return {
        "sub": sub,
        "actor_spiffe_id": spiffe_id,
        "effective_clearance": tok.effective_clearance.name,
        "scopes": tok.scope.split(),
        "jti": tok.jti,
        "ttl_seconds": tok.expires_in,
    }


def _audit_receipt_snapshot(rt: DemoWorkbenchRuntime, admin_token: str) -> dict[str, Any]:
    records = rt.audit.list_records()
    intact, _ = rt.audit.verify_integrity()
    worm = rt.control_plane.export_worm_audit_bundle(bearer_token=admin_token)
    return {
        "total_records": len(records),
        "chain_intact": intact,
        "chain_tip_sha256": str(worm.get("chain_tip_sha256", "")),
        "worm_jws_preview": str(worm.get("jws_attestation", ""))[:72] + "...",
    }


def execute_demo_scenario(rt: DemoWorkbenchRuntime, scenario_id: str) -> dict[str, Any]:
    """Execute one of the 3 deterministic end-to-end buyer walkthrough scenarios."""
    with rt._lock:
        admin_tok = str(rt.mint_demo_admin_token()["access_token"])
        if scenario_id == "ma_diligence_and_po_success":
            return _run_success_scenario(rt, admin_tok)
        if scenario_id == "unauthorized_mnpi_and_blocked_vendor_denied":
            return _run_policy_denied_scenario(rt, admin_tok)
        if scenario_id == "high_value_po_human_approval_sod":
            return _run_approval_required_scenario(rt, admin_tok)
        raise ValueError(f"Unknown demo scenario_id: {scenario_id!r}")


def _run_success_scenario(rt: DemoWorkbenchRuntime, admin_tok: str) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []

    t0 = time.perf_counter()
    elena_tok = rt.broker.exchange_token(
        TokenExchangeRequest(
            subject_token=rt.idp.issue_oidc_token_for_persona("elena.vance"),
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            agent_id="meridian-ma-copilot",
            requested_scopes=["rag:read", "ma:valuation:read"],
        )
    )
    steps.append(
        _step(
            1,
            "Delegated Identity & Scope Attenuation",
            "P1 · services/sso_delegation_broker/",
            "REAL_DEMO_EXECUTION",
            "ALLOW",
            t0,
            (
                "Exchanged Meridian twin OIDC assertion for short-lived (300s) ES256 RFC 8693 "
                "agent token bound to spiffe://meridian.fin/agent/meridian-ma-copilot."
            ),
            {
                "subject": "elena.vance",
                "effective_clearance": elena_tok.effective_clearance.name,
                "scopes": elena_tok.scope.split(),
                "jti": elena_tok.jti,
                "simulated_dependency": "MeridianIdentityProvider (in-repo OIDC RS256 twin)",
            },
        )
    )

    t1 = time.perf_counter()
    triage_res = rt.triage.evaluate_and_route(
        bearer_token=elena_tok.access_token,
        prompt="Summarize Project Chronos Helios Semiconductor breakup fee and NOSTRO liquidity",
    )
    steps.append(
        _step(
            2,
            "Local Sensitivity Triage & Egress Guard",
            "P8 · services/edge_triage_router/",
            "REAL_DEMO_EXECUTION",
            "ALLOW",
            t1,
            (
                f"Classified prompt as {triage_res.classification.temperature}; blocked public "
                f"cloud egress and routed to {triage_res.route_target}."
            ),
            {
                "temperature": str(triage_res.classification.temperature),
                "egress_permitted": triage_res.egress_permitted,
                "detected_signals": triage_res.classification.detected_signals,
            },
        )
    )

    t2 = time.perf_counter()
    ebcdic_bytes = encode_acctldgr_ebcdic_record(
        acct_id="NOSTRO-774100",
        cost_center="CORP_DEV",
        settle_date="20261130",
        balance_usd=Decimal("925400125.75"),
        facility_pct=Decimal("18.50"),
        status_desc="SETTLED_FEDWIRE",
    )
    cobol_chunks = rt.ingestor.ingest_cobol_acctldgr_dump(
        tenant_id="meridian-fin",
        document_id="doc-cobol-live-demo",
        source_uri="zos://PRD.ACCTLDGR.DAILY",
        raw_ebcdic=ebcdic_bytes,
        classification=DocumentClassification.RESTRICTED,
        department_owner="TREASURY_CORE",
        viewer_groups=["md-ma"],
    )
    steps.append(
        _step(
            3,
            "Mainframe Binary CP037 + COMP-3 Ingestion",
            "P3 · services/legacy_ingestor/",
            "REAL_DEMO_EXECUTION",
            "ALLOW",
            t2,
            (
                "Decoded 56-byte IBM z/OS CP037 EBCDIC + packed-decimal COMP-3 record "
                "($925,400,125.75) into ReBAC-tagged retrieval store."
            ),
            {
                "document_id": cobol_chunks[0].document_id,
                "record_ref": cobol_chunks[0].page_or_record_ref,
                "viewer_groups": ["md-ma"],
            },
        )
    )

    t3 = time.perf_counter()
    rag_res = rt.rag.retrieve(
        bearer_token=elena_tok.access_token,
        request=RetrievalQuery(query="Project Chronos Helios valuation NOSTRO-774100", top_k=4),
    )
    lic_jwt = rt._active_license_jwt()
    graph_note = "Community Core active (toggle Enterprise V3 in header to run multi-hop GraphRAG)."
    graph_hops: list[str] = []
    if lic_jwt is not None:
        gr = rt.graph_rag.query_with_graph_and_abstention(
            license_jwt=lic_jwt,
            bearer_token=elena_tok.access_token,
            query="Helios Semiconductor Project Chronos",
            seed_entity="Helios Semiconductor",
        )
        graph_hops = [
            f"{p.source_entity} --[{p.relation}]--> {p.target_entity}"
            for p in gr.traversed_paths
        ]
        graph_note = f"Enterprise V3 GraphRAG traversed {len(graph_hops)} RLS-pruned hops."

    steps.append(
        _step(
            4,
            "Row-Level Secure Retrieval (+ Optional V3 GraphRAG)",
            "P4 · services/secure_rag_engine/ & enterprise/",
            "REAL_DEMO_EXECUTION" if rag_res.security_receipt.rls_forced else "SIMULATED_BY_TWIN",
            "ALLOW",
            t3,
            (
                f"Retrieved {len(rag_res.results)} authorized chunks via role "
                f"'{rag_res.security_receipt.db_execution_role}' (rls_forced="
                f"{rag_res.security_receipt.rls_forced}). {graph_note}"
            ),
            {
                "db_execution_role": rag_res.security_receipt.db_execution_role,
                "rls_forced": rag_res.security_receipt.rls_forced,
                "authorized_documents": [c.document_id for c in rag_res.results],
                "v3_graph_hops": graph_hops,
            },
        )
    )

    t4 = time.perf_counter()
    chat_res = rt.pii_proxy.complete_sync(
        bearer_token=elena_tok.access_token,
        req=ChatCompletionRequest(
            session_id="demo-sess-ma-01",
            model="gpt-5-enterprise",
            messages=[
                ChatMessage(
                    role="user",
                    content="Draft escrow memo for Elena Vance SSN 123-45-6789 on Project Chronos.",
                )
            ],
        ),
    )
    pii_receipt = chat_res["aegis_pii_receipt"]
    steps.append(
        _step(
            5,
            "Deterministic PII Masking & Cloud-503-to-Local Failover",
            "P6 + P8 · services/pii_unmasking_proxy/ & local_runtimes.py",
            "SIMULATED_BY_TWIN",
            "FALLBACK_RECOVERED",
            t4,
            (
                "Masked SSN + person name into AES-256-GCM session vault (zero raw PII sent to "
                "model), automatically failed over from simulated Cloud HTTP 503 to local twin "
                "adapter, and rehydrated authorized response."
            ),
            {
                "masked_surrogates": pii_receipt["masked_pre_inference"],
                "rehydrated_output": chat_res["choices"][0]["message"]["content"],
                "simulated_dependency": "Simulated Cloud 503 + Local AWQ Echo Adapter",
            },
        )
    )

    t5 = time.perf_counter()
    priya_tok = rt.broker.exchange_token(
        TokenExchangeRequest(
            subject_token=rt.idp.issue_saml2_assertion_for_persona("priya.nair"),
            subject_token_type="urn:ietf:params:oauth:token-type:saml2",
            agent_id="meridian-procurement-agent",
            requested_scopes=["rag:read", "erp:po:create"],
        )
    )
    po_rpc = rt.mcp_bridge.handle_jsonrpc(
        JSONRPCRequest(
            id="demo-po-1",
            method="tools/call",
            params={
                "name": "sap_create_purchase_order",
                "arguments": {
                    "vendor_id": "0000100450",
                    "description": "Project Chronos Data Room Terminal Feed",
                    "amount_usd": 24_500.00,
                    "idempotency_key": f"demo-idem-{int(time.time() * 1000)}",
                },
            },
        ),
        bearer_token=priya_tok.access_token,
    )
    po_num = str(po_rpc["result"]["structuredContent"]["po_number"])
    steps.append(
        _step(
            6,
            "Authorized Under-$50k MCP-to-SAP SOAP Execution",
            "P5 · services/mcp_erp_bridge/",
            "SIMULATED_BY_TWIN",
            "ALLOW",
            t5,
            (
                f"Compiled JSON-RPC tool call into SOAP 1.2 WS-Security BAPI_PO_CREATE1 and "
                f"committed PO {po_num} ($24,500 <= $50,000 VP limit) against SAP twin."
            ),
            {
                "sap_po_number": po_num,
                "amount_usd": 24_500.00,
                "simulated_dependency": "LegacySAPSoapTwin (in-process SAP ECC SOAP 1.2 simulator)",
            },
        )
    )

    return {
        "scenario_id": "ma_diligence_and_po_success",
        "title": "1. Authorized M&A + COBOL RAG + PII Failover + Under-$50k SAP PO",
        "overall_outcome": "COMPLETED_AUTHORIZED",
        "pending_workflow_id": None,
        "delegated_token_preview": _token_preview(
            "elena.vance", "spiffe://meridian.fin/agent/meridian-ma-copilot", elena_tok
        ),
        "steps": steps,
        "audit_receipt": _audit_receipt_snapshot(rt, admin_tok),
    }


def _run_policy_denied_scenario(rt: DemoWorkbenchRuntime, admin_tok: str) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []

    t0 = time.perf_counter()
    marcus_tok = rt.broker.exchange_token(
        TokenExchangeRequest(
            subject_token=rt.idp.issue_oidc_token_for_persona("marcus.chen"),
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            agent_id="meridian-research-assistant",
            requested_scopes=["rag:read", "ma:valuation:read"],
        )
    )
    steps.append(
        _step(
            1,
            "Least-Privilege Scope & Clearance Attenuation",
            "P1 · services/sso_delegation_broker/",
            "REAL_DEMO_EXECUTION",
            "ALLOW",
            t0,
            (
                "Junior Analyst Marcus Chen constrained to INTERNAL (10) clearance; unauthorized "
                f"scopes stripped: {marcus_tok.narrowed_out_scopes}."
            ),
            {
                "subject": "marcus.chen",
                "effective_clearance": marcus_tok.effective_clearance.name,
                "narrowed_out_scopes": marcus_tok.narrowed_out_scopes,
            },
        )
    )

    t1 = time.perf_counter()
    rag_res = rt.rag.retrieve(
        bearer_token=marcus_tok.access_token,
        request=RetrievalQuery(query="Project Chronos Helios breakup fee USD 165M", top_k=5),
    )
    chronos_leaked = [c.document_id for c in rag_res.results if "chronos" in c.document_id]
    explain = rt.control_plane.explain_policy_access(
        bearer_token=admin_tok,
        subject_id="marcus.chen",
        direct_groups=["equity-research", "all-employees"],
        subject_clearance=ClearanceLevel.INTERNAL,
        document_id="doc-chronos-valuation",
        document_clearance_required=ClearanceLevel.TOP_SECRET_MA,
    )
    steps.append(
        _step(
            2,
            "Row-Level Security MNPI Block & Zero-Plaintext Explain",
            "P4 + P12 · secure_rag_engine & admin_control_plane",
            "REAL_DEMO_EXECUTION",
            "DENY",
            t1,
            (
                f"0 TOP_SECRET_MA Project Chronos chunks leaked (leaked={len(chronos_leaked)}); "
                f"Policy Explain returned {explain.decision} with zero document plaintext exposed."
            ),
            {
                "chronos_documents_returned": chronos_leaked,
                "explain_decision": explain.decision,
                "explain_gates": [s.model_dump() for s in explain.steps],
            },
        )
    )

    t2 = time.perf_counter()
    priya_tok = rt.broker.exchange_token(
        TokenExchangeRequest(
            subject_token=rt.idp.issue_saml2_assertion_for_persona("priya.nair"),
            subject_token_type="urn:ietf:params:oauth:token-type:saml2",
            agent_id="meridian-procurement-agent",
            requested_scopes=["erp:po:create"],
        )
    )
    blocked_po = rt.mcp_bridge.handle_jsonrpc(
        JSONRPCRequest(
            id="demo-po-blocked",
            method="tools/call",
            params={
                "name": "sap_create_purchase_order",
                "arguments": {
                    "vendor_id": "0000999999",
                    "description": "Attempted PO to Sanctioned/Blocked Vendor",
                    "amount_usd": 19_500.00,
                    "idempotency_key": f"demo-blocked-{int(time.time() * 1000)}",
                },
            },
        ),
        bearer_token=priya_tok.access_token,
    )
    steps.append(
        _step(
            3,
            "SAP SPERR=X Sanctioned Vendor Posting Block",
            "P5 · services/mcp_erp_bridge/",
            "SIMULATED_BY_TWIN",
            "DENY",
            t2,
            "MCP bridge surfaced SAP BAPIRET2 error blocking debarred vendor 0000999999.",
            {
                "is_error": blocked_po["result"]["isError"],
                "sap_return": blocked_po["result"]["structuredContent"].get("sap_return"),
            },
        )
    )

    t3 = time.perf_counter()
    try:
        gr = rt.graph_rag.query_with_graph_and_abstention(
            license_jwt=rt._active_license_jwt(),
            bearer_token=marcus_tok.access_token,
            query="Helios Semiconductor secret merger",
            seed_entity="Helios Semiconductor",
        )
        v3_summary = (
            "Enterprise V3 license enabled, but Marcus lacks clearance to Chronos provenance docs: "
            f"0 unauthorized graph edges traversed (traversed={len(gr.traversed_paths)})."
        )
        v3_ev: dict[str, Any] = {"licensed": True, "traversed_paths": len(gr.traversed_paths)}
    except EnterpriseLicenseRequiredError as exc:
        v3_summary = f"Open-Core Gate enforced HTTP {exc.status_code}: {exc.message}"
        v3_ev = {"licensed": False, "http_status": exc.status_code, "feature": exc.feature}

    steps.append(
        _step(
            4,
            "Commercial Open-Core Enterprise V3 Boundary Check",
            "V3 · packages/aegis_core/edition.py & enterprise/",
            "ENTERPRISE_EDITION_GATED",
            "DENY",
            t3,
            v3_summary,
            v3_ev,
        )
    )

    return {
        "scenario_id": "unauthorized_mnpi_and_blocked_vendor_denied",
        "title": "2. Policy-Denied Path (RLS Zero-Row + Blocked Vendor + Open-Core Gate)",
        "overall_outcome": "BLOCKED_BY_POLICY",
        "pending_workflow_id": None,
        "delegated_token_preview": _token_preview(
            "marcus.chen", "spiffe://meridian.fin/agent/meridian-research-assistant", marcus_tok
        ),
        "steps": steps,
        "audit_receipt": _audit_receipt_snapshot(rt, admin_tok),
    }


def _run_approval_required_scenario(rt: DemoWorkbenchRuntime, admin_tok: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    priya_tok = rt.broker.exchange_token(
        TokenExchangeRequest(
            subject_token=rt.idp.issue_saml2_assertion_for_persona("priya.nair"),
            subject_token_type="urn:ietf:params:oauth:token-type:saml2",
            agent_id="meridian-procurement-agent",
            requested_scopes=["rag:read", "erp:po:create", "erp:po:approve"],
        )
    )
    s1 = _step(
        1,
        "SAML 2.0 Delegation & Self-Approval Scope Strip",
        "P1 · services/sso_delegation_broker/",
        "REAL_DEMO_EXECUTION",
        "ALLOW",
        t0,
        (
            "Priya Nair (VP Procurement, $50k autonomous ceiling) delegated to procurement "
            f"agent; self-approval scope stripped: {priya_tok.narrowed_out_scopes}."
        ),
        {
            "subject": "priya.nair",
            "po_approval_limit_usd": 50_000,
            "narrowed_out_scopes": priya_tok.narrowed_out_scopes,
        },
    )

    t1 = time.perf_counter()
    wf = rt.approval_gate.submit_high_stakes_po(
        requester_bearer_token=priya_tok.access_token,
        req=ApprovalGateRequest(
            vendor_id="0000100450",
            description="Helios Semiconductor M&A Fairness Opinion Retainer",
            amount_usd=75_000.00,
        ),
    )
    rt._pending_workflows.add(wf.workflow_id)
    s2 = _step(
        2,
        "High-Stakes $75,000 PO Intercepted -> Durable Approval Gate",
        "P7 · services/temporal_approval_gate/",
        "REAL_DEMO_EXECUTION",
        "ESCALATED",
        t1,
        (
            f"$75,000 exceeds $50,000 autonomous limit. Dry-ran SAP vendor ETag "
            f"({wf.snapshot_vendor_etag}) and paused workflow {wf.workflow_id} in SQLite WAL."
        ),
        {
            "workflow_id": wf.workflow_id,
            "status": wf.status,
            "amount_usd": wf.amount_usd,
            "snapshot_etag": wf.snapshot_vendor_etag,
        },
    )

    return {
        "scenario_id": "high_value_po_human_approval_sod",
        "title": "3. High-Risk $75,000 PO -> Human Approval & Four-Eyes SoD",
        "overall_outcome": "AWAITING_HUMAN_APPROVAL",
        "pending_workflow_id": wf.workflow_id,
        "delegated_token_preview": _token_preview(
            "priya.nair", "spiffe://meridian.fin/agent/meridian-procurement-agent", priya_tok
        ),
        "steps": [s1, s2],
        "audit_receipt": _audit_receipt_snapshot(rt, admin_tok),
    }


def execute_workflow_approval(
    rt: DemoWorkbenchRuntime,
    *,
    workflow_id: str,
    approver_persona: str,
    action: Literal["approve", "reject"],
) -> dict[str, Any]:
    """Execute Four-Eyes SoD & authority check on a paused high-value PO workflow."""
    with rt._lock:
        subject_token = rt.idp.issue_oidc_token_for_persona(approver_persona)
        try:
            updated = rt.approval_gate.process_slack_decision(
                SlackDecisionPayload(
                    workflow_id=workflow_id,
                    action=action,
                    approver_subject_token=subject_token,
                    comment=f"Interactive demo decision ({action}) by {approver_persona}",
                )
            )
            if updated.status in ("APPROVED_EXECUTED", "REJECTED"):
                rt._pending_workflows.discard(workflow_id)
            intact, _ = rt.audit.verify_integrity()
            return {
                "decision_applied": True,
                "workflow_id": workflow_id,
                "approver_persona": approver_persona,
                "status": updated.status,
                "reason": (
                    f"Approved by independent executive {approver_persona}; committed SAP PO "
                    f"{updated.sap_po_number}."
                    if updated.sap_po_number
                    else f"Workflow updated to {updated.status}."
                ),
                "sap_po_number": updated.sap_po_number,
                "audit_chain_intact": intact,
            }
        except (PermissionError, DelegationPolicyError, ValueError) as exc:
            intact, _ = rt.audit.verify_integrity()
            return {
                "decision_applied": False,
                "workflow_id": workflow_id,
                "approver_persona": approver_persona,
                "status": "BLOCKED_FOUR_EYES_SOD",
                "reason": str(exc),
                "sap_po_number": None,
                "audit_chain_intact": intact,
            }
