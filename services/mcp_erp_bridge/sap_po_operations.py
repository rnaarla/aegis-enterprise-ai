"""SAP S/4HANA Purchase Order & Vendor BAPI Executor with RAR, TOCTOU, TESTRUN & WAL Outbox."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from aegis_core.dsa import BoundedLRUTTLCache
from aegis_core.models import AuditEventType, DelegatedTokenClaims
from aegis_core.ports import AuditLedgerPort
from mcp_erp_bridge.soap_client import (
    SOAPTransportPort,
    build_wsse_soap_envelope,
    parse_sap_bapiret2_response,
)
from mcp_erp_bridge.wsdl_compiler import DurableIdempotencyOutbox

PO_EXECUTIVE_GATE_USD = 50_000.0


class SAPPurchaseOrderExecutor:
    """Information-expert executor for SAP Vendor & Purchase Order BAPIs and L1+L2 idempotency."""

    def __init__(
        self,
        *,
        soap_transport: SOAPTransportPort,
        audit_ledger: AuditLedgerPort,
        wsse_username: str = "SVC_AEGIS_RFC",
        wsse_credential: str = "sap_rfc_twin_credential",
        idempotency_max_entries: int = 50_000,
        idempotency_ttl_seconds: float = 86_400.0,
        durable_outbox_path: Path | None = None,
        enforce_preflight_testrun: bool = True,
    ) -> None:
        self._soap = soap_transport
        self._audit = audit_ledger
        self._wsse_user = wsse_username
        self._wsse_pass = wsse_credential
        self._enforce_testrun = enforce_preflight_testrun
        self.idempotency_cache: BoundedLRUTTLCache[str, tuple[str, dict[str, Any]]] = BoundedLRUTTLCache(
            max_size=idempotency_max_entries, default_ttl_seconds=idempotency_ttl_seconds
        )
        self.durable_outbox = (
            DurableIdempotencyOutbox(durable_outbox_path) if durable_outbox_path is not None else None
        )

    def _soap_call(self, operation: str, params: dict[str, str]) -> tuple[int, bytes]:
        env = build_wsse_soap_envelope(
            operation, params, wsse_username=self._wsse_user, wsse_credential=self._wsse_pass
        )
        return self._soap.post_envelope(env)

    def get_idempotent_entry(self, key: str) -> tuple[str, dict[str, Any]] | None:
        hit = self.idempotency_cache.get(key)
        if hit is not None:
            return hit
        if self.durable_outbox is not None:
            durable_hit = self.durable_outbox.get(key)
            if durable_hit is not None:
                self.idempotency_cache.put(key, durable_hit)
                return durable_hit
        return None

    def put_idempotent_entry(self, key: str, fingerprint: str, payload: dict[str, Any]) -> None:
        self.idempotency_cache.put(key, (fingerprint, payload))
        if self.durable_outbox is not None:
            self.durable_outbox.put(key, fingerprint, payload)

    def call_vendor_getdetail(
        self, rpc_id: int | str | None, claims: DelegatedTokenClaims, args: dict[str, Any]
    ) -> dict[str, Any]:
        vendor_id = str(args.get("vendor_id", "")).strip()
        status, resp_bytes = self._soap_call("BAPI_VENDOR_GETDETAIL", {"LIFNR": vendor_id})
        if status != 200:
            return self._mcp_tool_result(
                rpc_id, is_error=True, payload={"error": "soap_transport_fault", "http_status": status}
            )
        fields, bapi_ret = parse_sap_bapiret2_response(resp_bytes)
        return self._mcp_tool_result(
            rpc_id,
            is_error=bapi_ret["type"] in ("E", "A"),
            payload={
                "vendor_id": fields.get("LIFNR", vendor_id),
                "vendor_name": fields.get("NAME1", ""),
                "company_code": fields.get("BUKRS", ""),
                "purchasing_blocked": fields.get("SPERR", "") == "X",
                "bank_iban": fields.get("BANKN", ""),
                "state_etag": fields.get("STATE_ETAG", ""),
                "sap_return": bapi_ret,
                "queried_by": claims.sub,
            },
        )

    def call_po_cancel(
        self, rpc_id: int | str | None, claims: DelegatedTokenClaims, args: dict[str, Any]
    ) -> dict[str, Any]:
        po_number = str(args.get("po_number", "")).strip()
        status, resp_bytes = self._soap_call("BAPI_PO_CANCEL", {"EBELN": po_number})
        if status != 200:
            return self._mcp_tool_result(
                rpc_id, is_error=True, payload={"error": "soap_transport_fault", "http_status": status}
            )
        fields, bapi_ret = parse_sap_bapiret2_response(resp_bytes)
        return self._mcp_tool_result(
            rpc_id,
            is_error=bapi_ret["type"] in ("E", "A"),
            payload={
                "po_number": fields.get("EBELN", po_number),
                "cancelled": fields.get("CANCELLED", "") == "X",
                "sap_return": bapi_ret,
                "reversed_by": claims.sub,
            },
        )

    def call_po_create(
        self,
        rpc_id: int | str | None,
        claims: DelegatedTokenClaims,
        args: dict[str, Any],
        *,
        dry_run: bool,
    ) -> dict[str, Any]:
        vendor_id = str(args.get("vendor_id", "")).strip()
        company_code = str(args.get("company_code", "1000")).strip()
        description = str(args.get("description", "")).strip()
        amount_usd = round(float(args.get("amount_usd", 0.0)), 2)
        idempotency_key = str(args.get("idempotency_key", "")).strip()
        expected_state_etag = str(args.get("expected_vendor_state_etag", "")).strip()
        payload_fingerprint = ""

        if not dry_run:
            if not idempotency_key:
                return self._rpc_error(
                    rpc_id, -32602, "idempotency_key is mandatory for SAP write operations"
                )
            eff_limit = self._resolve_po_authority_ceiling(claims)
            if amount_usd > eff_limit or (
                amount_usd > PO_EXECUTIVE_GATE_USD and "erp:po:approve" not in claims.scopes
            ):
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    event_type=AuditEventType.TOKEN_EXCHANGE_DENIED,
                    human_subject=claims.sub,
                    actor_id=claims.act.sub,
                    jti=claims.jti,
                    decision="DENY",
                    detail={
                        "tool": "sap_create_purchase_order",
                        "reason": "approval_gate_required",
                        "amount_usd": amount_usd,
                        "principal_limit_usd": eff_limit,
                    },
                )
                msg = (
                    f"PO amount USD {amount_usd:,.2f} exceeds autonomous authority "
                    f"(limit USD {eff_limit:,.2f}); route via Temporal Gate."
                )
                return self._mcp_tool_result(
                    rpc_id,
                    is_error=True,
                    payload={"error": "temporal_approval_required", "message": msg},
                )

            fp_doc = {
                "vendor_id": vendor_id,
                "company_code": company_code,
                "description": description,
                "amount_usd": amount_usd,
            }
            payload_fingerprint = hashlib.sha256(
                json.dumps(fp_doc, sort_keys=True).encode("utf-8")
            ).hexdigest()

            existing = self.get_idempotent_entry(idempotency_key)
            if existing is not None:
                cached_fp, cached_res = existing
                if cached_fp != payload_fingerprint:
                    return self._rpc_error(
                        rpc_id, -32009, "Idempotency key conflict: reused key with different PO parameters"
                    )
                replay_copy = {**cached_res, "idempotent_replay": True}
                return self._mcp_tool_result(rpc_id, is_error=False, payload=replay_copy)

            if expected_state_etag:
                etag_err = self._verify_etag_unchanged(
                    rpc_id, vendor_id=vendor_id, expected_state_etag=expected_state_etag
                )
                if etag_err is not None:
                    return etag_err

            preflight_err = self._run_preflight_simulation(
                rpc_id,
                claims=claims,
                vendor_id=vendor_id,
                company_code=company_code,
                description=description,
                amount_usd=amount_usd,
            )
            if preflight_err is not None:
                return preflight_err

        bapi_params = self._build_po_bapi_params(
            claims,
            vendor_id=vendor_id,
            company_code=company_code,
            description=description,
            amount_usd=amount_usd,
            testrun=dry_run,
        )
        status, resp_bytes = self._soap_call("BAPI_PO_CREATE1", bapi_params)
        if status != 200:
            return self._mcp_tool_result(
                rpc_id, is_error=True, payload={"error": "soap_transport_fault", "http_status": status}
            )

        fields, bapi_ret = parse_sap_bapiret2_response(resp_bytes)
        is_err = bapi_ret["type"] in ("E", "A")
        result_payload: dict[str, Any] = {
            "po_number": fields.get("EBELN", ""),
            "vendor_id": vendor_id,
            "amount_usd": amount_usd,
            "dry_run": dry_run,
            "vendor_state_etag": fields.get("STATE_ETAG", ""),
            "sap_return": bapi_ret,
            "idempotent_replay": False,
        }
        if not dry_run and not is_err:
            self.put_idempotent_entry(idempotency_key, payload_fingerprint, result_payload)
        return self._mcp_tool_result(rpc_id, is_error=is_err, payload=result_payload)

    @staticmethod
    def _resolve_po_authority_ceiling(claims: DelegatedTokenClaims) -> float:
        """Resolve autonomous PO limit attenuated by RFC 9396 RAR `sap_po` max_amount_usd."""
        rar_max_usd: float | None = None
        for detail in claims.authorization_details:
            if detail.type == "sap_po" and detail.max_amount_usd is not None:
                rar_max_usd = detail.max_amount_usd
        base_limit = float(claims.po_approval_limit_usd)
        return min(base_limit, rar_max_usd) if rar_max_usd is not None else base_limit

    def _verify_etag_unchanged(
        self, rpc_id: int | str | None, *, vendor_id: str, expected_state_etag: str
    ) -> dict[str, Any] | None:
        """Verify SAP vendor master ETag has not drifted mid-approval (anti-TOCTOU)."""
        _, v_bytes = self._soap_call("BAPI_VENDOR_GETDETAIL", {"LIFNR": vendor_id})
        v_fields, _ = parse_sap_bapiret2_response(v_bytes)
        live_etag = v_fields.get("STATE_ETAG", "")
        if live_etag and live_etag != expected_state_etag:
            return self._mcp_tool_result(
                rpc_id,
                is_error=True,
                payload={
                    "error": "toctou_erp_state_drift",
                    "expected_etag": expected_state_etag,
                    "actual_etag": live_etag,
                    "message": "Aborted SAP PO commit: vendor master record changed mid-approval",
                },
            )
        return None

    def _run_preflight_simulation(
        self,
        rpc_id: int | str | None,
        *,
        claims: DelegatedTokenClaims,
        vendor_id: str,
        company_code: str,
        description: str,
        amount_usd: float,
    ) -> dict[str, Any] | None:
        """Execute mandatory SAP `TESTRUN='X'` preflight validation prior to live commit."""
        if not self._enforce_testrun:
            return None
        bapi_params = self._build_po_bapi_params(
            claims,
            vendor_id=vendor_id,
            company_code=company_code,
            description=description,
            amount_usd=amount_usd,
            testrun=True,
        )
        sim_status, sim_bytes = self._soap_call("BAPI_PO_CREATE1", bapi_params)
        if sim_status == 200:
            _, sim_ret = parse_sap_bapiret2_response(sim_bytes)
            if sim_ret["type"] in ("E", "A"):
                return self._mcp_tool_result(
                    rpc_id,
                    is_error=True,
                    payload={
                        "po_number": "",
                        "vendor_id": vendor_id,
                        "amount_usd": amount_usd,
                        "dry_run": True,
                        "sap_return": sim_ret,
                        "idempotent_replay": False,
                    },
                )
        return None

    @staticmethod
    def _build_po_bapi_params(
        claims: DelegatedTokenClaims,
        *,
        vendor_id: str,
        company_code: str,
        description: str,
        amount_usd: float,
        testrun: bool,
    ) -> dict[str, str]:
        return {
            "LIFNR": vendor_id,
            "BUKRS": company_code,
            "TXZ01": description,
            "NETPR": f"{amount_usd:.2f}",
            "ERNAM": claims.sub,
            "AFNAM": claims.sub if "erp:po:approve" in claims.scopes else "",
            "TESTRUN": "X" if testrun else "",
        }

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


__all__ = ["PO_EXECUTIVE_GATE_USD", "SAPPurchaseOrderExecutor"]
