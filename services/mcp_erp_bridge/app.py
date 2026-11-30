"""FastAPI Streamable HTTP JSON-RPC 2.0 transport for Project 5 MCP-to-ERP Bridge."""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from aegis_core.http_middleware import install_aegis_http_layer
from aegis_core.models import JSONRPCRequest

if TYPE_CHECKING:
    from mcp_erp_bridge.bridge import MCPERPBridgeServer


def create_mcp_erp_app(mcp_server: MCPERPBridgeServer) -> FastAPI:
    """Create observable HTTP JSON-RPC 2.0 transport for the MCP-to-SAP SOAP Bridge."""
    app = FastAPI(title="Aegis MCP-to-SAP SOAP Bridge", version="0.3.0")
    install_aegis_http_layer(app, service_name="mcp-erp-bridge")

    @app.post("/mcp")
    def post_mcp(
        request: Request,
        rpc: JSONRPCRequest,
        authorization: str | None = Header(default=None),
        dpop: str | None = Header(default=None, alias="DPoP"),
        client_cert_x5t: str | None = Header(default=None, alias="X-Client-Cert-Thumbprint-S256"),
    ) -> JSONResponse:
        token: str | None = None
        if authorization:
            if authorization.startswith("Bearer "):
                token = authorization.removeprefix("Bearer ").strip()
            elif authorization.startswith("DPoP "):
                token = authorization.removeprefix("DPoP ").strip()
        raw_url = str(request.url).split("?", 1)[0]
        resp = mcp_server.handle_jsonrpc(
            rpc,
            bearer_token=token,
            dpop_proof_jwt=dpop,
            expected_htm=request.method,
            expected_htu=raw_url,
            presented_mtls_x5t_s256=client_cert_x5t,
        )
        return JSONResponse(status_code=200, content=resp)

    return app
