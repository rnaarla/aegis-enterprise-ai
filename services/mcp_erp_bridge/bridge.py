"""Domain MCP JSON-RPC 2.0 Dispatcher with AIMD Congestion Control, Durable WAL Outbox & Saga."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from aegis_core.aimd import AIMDConcurrencyLimiter, BackpressureShedError
from aegis_core.crypto import TokenVerificationError
from aegis_core.models import DelegatedTokenClaims, JSONRPCRequest
from aegis_core.ports import AuditLedgerPort, DelegationPolicyError, TokenVerifierPort
from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry
from aegis_core.telemetry import AegisTelemetry
from mcp_erp_bridge.app import create_mcp_erp_app
from mcp_erp_bridge.sap_po_operations import PO_EXECUTIVE_GATE_USD, SAPPurchaseOrderExecutor
from mcp_erp_bridge.soap_client import DirectInProcessSOAPTransport, HttpSOAPTransport, SOAPTransportPort
from mcp_erp_bridge.wsdl_compiler import (
    DurableIdempotencyOutbox,
    MultiERPSagaCoordinator,
    compile_wsdl_to_mcp_tools,
)

_TOOL_REQUIRED_SCOPES: dict[str, tuple[str, ...]] = {
    "sap_get_vendor_status": ("erp:vendor:read", "rag:read"),
    "sap_simulate_purchase_order": ("erp:po:simulate", "erp:po:create"),
    "sap_create_purchase_order": ("erp:po:create",),
    "sap_cancel_purchase_order": ("erp:po:cancel", "erp:po:create"),
}


class MCPERPBridgeServer:
    """Standards-compliant JSON-RPC 2.0 MCP Server bridging AI agents to SAP/Oracle/REST/RPA."""

    def __init__(
        self,
        *,
        broker: TokenVerifierPort,
        soap_transport: SOAPTransportPort,
        audit_ledger: AuditLedgerPort,
        wsse_username: str = "SVC_AEGIS_RFC",
        wsse_credential: str = "sap_rfc_twin_credential",
        telemetry: AegisTelemetry | None = None,
        idempotency_max_entries: int = 50_000,
        idempotency_ttl_seconds: float = 86_400.0,
        durable_outbox_path: Path | None = None,
        aimd_limiter: AIMDConcurrencyLimiter | None = None,
        enforce_preflight_testrun: bool = True,
        sli_registry: SLIRegistry | None = None,
    ) -> None:
        self._broker = broker
        self._soap = soap_transport
        self._audit = audit_ledger
        self._wsse_user = wsse_username
        self._wsse_pass = wsse_credential
        self._telemetry = telemetry or AegisTelemetry("aegis-mcp-erp-bridge")
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY
        self._aimd = aimd_limiter or AIMDConcurrencyLimiter(
            "sap-abap-dialog-pool", initial_limit=24, min_limit=2, max_limit=64
        )
        self._enforce_testrun = enforce_preflight_testrun
        self._sap_ops = SAPPurchaseOrderExecutor(
            soap_transport=soap_transport,
            audit_ledger=audit_ledger,
            wsse_username=wsse_username,
            wsse_credential=wsse_credential,
            idempotency_max_entries=idempotency_max_entries,
            idempotency_ttl_seconds=idempotency_ttl_seconds,
            durable_outbox_path=durable_outbox_path,
            enforce_preflight_testrun=enforce_preflight_testrun,
        )
        self._idempotency_cache = self._sap_ops.idempotency_cache
        self._durable_outbox = self._sap_ops.durable_outbox
        self._saga = MultiERPSagaCoordinator()
        self._extra_tools: list[dict[str, Any]] = []
        self._extra_tool_scopes: dict[str, tuple[str, ...]] = {}
        self._extra_handlers: dict[
            str, Callable[[DelegatedTokenClaims, str, dict[str, Any]], dict[str, Any]]
        ] = {}

    @property
    def aimd_limiter(self) -> AIMDConcurrencyLimiter:
        return self._aimd

    def introspect_wsdl_tools(self, wsdl_xml: bytes) -> list[dict[str, Any]]:
        """Auto-compile customer WSDL XML operations into MCP tool JSON Schemas."""
        return compile_wsdl_to_mcp_tools(wsdl_xml, namespace_prefix="sap")

    def register_compiled_tools(
        self,
        tools: list[dict[str, Any]],
        *,
        handler: Callable[[DelegatedTokenClaims, str, dict[str, Any]], dict[str, Any]],
        required_scopes: tuple[str, ...] = ("erp:po:create",),
    ) -> None:
        """Register OpenAPI REST, Oracle ERP, or Governed Browser tools with per-tool scopes."""
        for tool_def in tools:
            name = str(tool_def["name"])
            self._extra_tools.append(tool_def)
            self._extra_tool_scopes[name] = required_scopes
            self._extra_handlers[name] = handler

    def handle_jsonrpc(
        self,
        rpc: JSONRPCRequest,
        *,
        bearer_token: str | None,
        dpop_proof_jwt: str | None = None,
        expected_htm: str | None = None,
        expected_htu: str | None = None,
        presented_mtls_x5t_s256: str | None = None,
    ) -> dict[str, Any]:
        if rpc.jsonrpc != "2.0":
            return self._rpc_error(rpc.id, -32600, "Invalid JSON-RPC version; expected '2.0'")
        if rpc.method == "initialize":
            caps = {
                "tools": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
            }
            init_res = {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "aegis-sap-erp-mcp", "version": "0.3.0"},
                "capabilities": caps,
            }
            return {"jsonrpc": "2.0", "id": rpc.id, "result": init_res}
        if rpc.method == "ping":
            return {"jsonrpc": "2.0", "id": rpc.id, "result": {"status": "pong"}}
        if rpc.method == "notifications/initialized":
            return {"jsonrpc": "2.0", "id": rpc.id, "result": {"acknowledged": True}}
        if rpc.method == "resources/list":
            return {"jsonrpc": "2.0", "id": rpc.id, "result": {"resources": []}}
        if rpc.method == "tools/list":
            all_tools = self._tool_definitions() + list(self._extra_tools)
            return {"jsonrpc": "2.0", "id": rpc.id, "result": {"tools": all_tools}}
        if rpc.method == "tools/call":
            if not bearer_token:
                return self._rpc_error(rpc.id, -32001, "Missing RFC 8693 Bearer token")
            params = rpc.params or {}
            tool_name = str(params.get("name", ""))
            raw_args = params.get("arguments", {})
            arguments = raw_args if isinstance(raw_args, dict) else {}
            return self._dispatch_tool_call(
                rpc.id,
                tool_name,
                arguments,
                bearer_token,
                dpop_proof_jwt=dpop_proof_jwt,
                expected_htm=expected_htm,
                expected_htu=expected_htu,
                presented_mtls_x5t_s256=presented_mtls_x5t_s256,
            )
        return self._rpc_error(rpc.id, -32601, f"Unsupported MCP method: {rpc.method!r}")

    def _dispatch_tool_call(
        self,
        rpc_id: int | str | None,
        tool_name: str,
        args: dict[str, Any],
        bearer_token: str,
        *,
        dpop_proof_jwt: str | None = None,
        expected_htm: str | None = None,
        expected_htu: str | None = None,
        presented_mtls_x5t_s256: str | None = None,
    ) -> dict[str, Any]:
        allowed_scopes = _TOOL_REQUIRED_SCOPES.get(tool_name) or self._extra_tool_scopes.get(tool_name)
        try:
            claims = self._broker.verify_and_check_revocation(
                bearer_token,
                required_scope=None,
                dpop_proof_jwt=dpop_proof_jwt,
                expected_htm=expected_htm,
                expected_htu=expected_htu,
                presented_mtls_x5t_s256=presented_mtls_x5t_s256,
            )
            if allowed_scopes is not None and not any(s in claims.scopes for s in allowed_scopes):
                raise DelegationPolicyError(
                    "insufficient_scope",
                    f"Tool {tool_name!r} requires one of {allowed_scopes}; token has {claims.scopes}",
                    status_code=403,
                )
        except (TokenVerificationError, DelegationPolicyError) as exc:
            return self._rpc_error(rpc_id, -32003, f"Token authorization rejected: {exc}")

        try:
            with (
                self._aimd.acquire() as current_window,
                self._telemetry.span(
                    "aegis.mcp.tool_call",
                    {
                        "mcp.tool.name": tool_name,
                        "aegis.sub": claims.sub,
                        "aegis.actor_id": claims.act.sub,
                        "aegis.jti": claims.jti,
                        "aegis.aimd_limit": current_window,
                    },
                ),
            ):
                self._sli.set_gauge("aegis_mcp_aimd_concurrency_limit", float(current_window))
                if tool_name == "sap_get_vendor_status":
                    return self._sap_ops.call_vendor_getdetail(rpc_id, claims, args)
                if tool_name == "sap_simulate_purchase_order":
                    return self._sap_ops.call_po_create(rpc_id, claims, args, dry_run=True)
                if tool_name == "sap_create_purchase_order":
                    return self._sap_ops.call_po_create(rpc_id, claims, args, dry_run=False)
                if tool_name == "sap_cancel_purchase_order":
                    return self._sap_ops.call_po_cancel(rpc_id, claims, args)
                if tool_name in self._extra_handlers:
                    out = self._extra_handlers[tool_name](claims, tool_name, args)
                    return self._mcp_tool_result(
                        rpc_id, is_error=bool(out.get("is_error", False)), payload=out
                    )
                return self._rpc_error(rpc_id, -32602, f"Unknown ERP tool: {tool_name!r}")
        except BackpressureShedError as exc:
            self._sli.inc_counter("aegis_mcp_aimd_shed_total", 1.0)
            return self._rpc_error(
                rpc_id, -32005, f"SAP ABAP adaptive concurrency protection shed request: {exc}"
            )

    def execute_po_with_downstream_saga(
        self, *, bearer_token: str, po_args: dict[str, Any], downstream_step: Any
    ) -> dict[str, Any]:
        """Create SAP PO and automatically compensate (`BAPI_PO_CANCEL`) if downstream step fails."""

        def _create_step() -> dict[str, Any]:
            req = JSONRPCRequest(
                id="saga-po",
                method="tools/call",
                params={"name": "sap_create_purchase_order", "arguments": po_args},
            )
            rpc = self.handle_jsonrpc(req, bearer_token=bearer_token)
            res = dict(rpc.get("result", {}).get("structuredContent", {}))
            if rpc.get("result", {}).get("isError", True):
                raise RuntimeError(f"SAP PO step failed: {res}")
            return res

        def _compensate_po(created: dict[str, Any]) -> None:
            ebeln = str(created.get("po_number", ""))
            if ebeln:
                req = JSONRPCRequest(
                    id="saga-cancel",
                    method="tools/call",
                    params={"name": "sap_cancel_purchase_order", "arguments": {"po_number": ebeln}},
                )
                self.handle_jsonrpc(req, bearer_token=bearer_token)
                self._sli.inc_counter("aegis_mcp_saga_compensations_total", 1.0)

        ok, results, compensated = self._saga.execute_saga(
            [
                ("sap_po_create", _create_step, _compensate_po),
                ("downstream_partner_sync", downstream_step, lambda _r: None),
            ]
        )
        return {"saga_succeeded": ok, "step_results": results, "compensated_steps": compensated}

    @staticmethod
    def _mcp_tool_result(
        rpc_id: int | str | None, *, is_error: bool, payload: dict[str, Any]
    ) -> dict[str, Any]:
        text = json.dumps(payload, sort_keys=True)
        res = {"isError": is_error, "content": [{"type": "text", "text": text}], "structuredContent": payload}
        return {"jsonrpc": "2.0", "id": rpc_id, "result": res}

    @staticmethod
    def _rpc_error(rpc_id: int | str | None, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _tool_definitions() -> list[dict[str, Any]]:
        return [
            {
                "name": "sap_get_vendor_status",
                "description": "Read SAP S/4HANA vendor master status, bank IBAN, and anti-TOCTOU state ETag.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"vendor_id": {"type": "string"}},
                    "required": ["vendor_id"],
                },
            },
            {
                "name": "sap_simulate_purchase_order",
                "description": "Execute SAP BAPI_PO_CREATE1 in TESTRUN=X simulation mode without writing records.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "vendor_id": {"type": "string"},
                        "company_code": {"type": "string"},
                        "description": {"type": "string"},
                        "amount_usd": {"type": "number"},
                    },
                    "required": ["vendor_id", "description", "amount_usd"],
                },
            },
            {
                "name": "sap_create_purchase_order",
                "description": "Commit an idempotent SAP Purchase Order with BAPIRET2 & TOCTOU verification.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "vendor_id": {"type": "string"},
                        "company_code": {"type": "string"},
                        "description": {"type": "string"},
                        "amount_usd": {"type": "number"},
                        "idempotency_key": {"type": "string"},
                        "expected_vendor_state_etag": {"type": "string"},
                    },
                    "required": ["vendor_id", "description", "amount_usd", "idempotency_key"],
                },
            },
            {
                "name": "sap_cancel_purchase_order",
                "description": "Execute compensating SAP BAPI_PO_CANCEL reversal for Saga rollback.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"po_number": {"type": "string"}},
                    "required": ["po_number"],
                },
            },
        ]


__all__ = [
    "PO_EXECUTIVE_GATE_USD",
    "DirectInProcessSOAPTransport",
    "DurableIdempotencyOutbox",
    "HttpSOAPTransport",
    "JSONRPCRequest",
    "MCPERPBridgeServer",
    "MultiERPSagaCoordinator",
    "SAPPurchaseOrderExecutor",
    "SOAPTransportPort",
    "compile_wsdl_to_mcp_tools",
    "create_mcp_erp_app",
]
