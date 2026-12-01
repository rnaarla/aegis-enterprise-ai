"""Streamlined FastAPI HTTP & Browser UI Transport for Project 12 Admin Control Plane.

Uses centralized boundary exception handlers (`install_aegis_http_layer`) and FastAPI
`Depends(require_bearer_token)` (`DRY` + `Fail Fast` + `Single Responsibility`), eliminating
repetitive per-route `try/except` auth boilerplate.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import Depends, FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from admin_control_plane.canary_and_governance import (
    CanaryStatusView,
    DualControlProposal,
    PolicyExplainPlanResult,
)
from admin_control_plane.scim_directory import SCIMUserResource
from admin_control_plane.secret_vault import MaskedConnectorSecret
from aegis_core.http_middleware import install_aegis_http_layer, require_bearer_token
from aegis_core.models import ClearanceLevel, DepartmentROIReport

if TYPE_CHECKING:
    from admin_control_plane.portal_api import (
        ControlPlaneService,
        PromptVersionRecord,
        RuntimeTenantConfig,
        TraceSpanSummary,
    )

_PORTAL_HTML_PATH = (
    Path(__file__).resolve().parents[2] / "apps" / "admin_portal" / "public" / "index.html"
)


class CreatePromptDraftRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    system_prompt: str = Field(min_length=20, max_length=16_000)


class ConfigureCanaryRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    canary_version_id: str
    weight_pct: int = Field(ge=0, le=100)


class RotateConnectorSecretRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    connector_name: str = Field(min_length=3, max_length=64)
    raw_secret_value: str = Field(min_length=8, max_length=1024)


class SCIMGroupSyncRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    scim_group: dict[str, Any]
    granted_document_ids: list[str] = Field(default_factory=list)


class PolicyExplainRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    subject_id: str
    direct_groups: list[str] = Field(default_factory=list)
    subject_clearance: ClearanceLevel
    document_id: str
    document_clearance_required: ClearanceLevel


class UpdateRuntimeConfigRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    llm_temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    rag_min_relevance_score: float = Field(default=0.0, ge=0.0, le=1.0)
    autonomous_po_ceiling_usd: float = Field(default=50_000.0, ge=0.0, le=10_000_000.0)
    canary_max_error_rate: float = Field(default=0.02, gt=0.0, le=0.5)
    enable_local_failover: bool = True
    enable_uuid_pii_surrogates: bool = False


def create_admin_control_plane_app(svc: ControlPlaneService) -> FastAPI:
    """Create observable FastAPI app serving Admin REST APIs & Self-Contained `/ui` Portal."""
    from admin_control_plane.portal_api import PromptPromotionError

    app = FastAPI(title="Aegis Self-Serve Customer Admin Control Plane", version="0.3.0")
    install_aegis_http_layer(
        app,
        service_name="admin-control-plane",
        token_error_status_code=403,
    )

    @app.exception_handler(PromptPromotionError)
    async def _handle_promotion_gate(_req: Request, exc: PromptPromotionError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": "shadow_replay_gate_failed",
                "message": exc.message,
                "replay_summary": exc.replay_summary.model_dump(),
            },
        )

    @app.exception_handler(ValueError)
    async def _handle_bad_input(_req: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": str(exc)})

    @app.exception_handler(KeyError)
    async def _handle_not_found(_req: Request, exc: KeyError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"error": str(exc)})

    @app.exception_handler(PermissionError)
    async def _handle_dual_control_denied(_req: Request, exc: PermissionError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"error": str(exc)})

    @app.get("/ui", response_class=HTMLResponse)
    def render_portal_ui() -> HTMLResponse:
        return HTMLResponse(content=_PORTAL_HTML_PATH.read_text(encoding="utf-8"), status_code=200)

    @app.get("/ui/assets/{asset_name}", include_in_schema=False)
    def render_portal_asset(asset_name: str) -> Response:
        allowed = {"demo_styles.css": "text/css; charset=utf-8", "demo_app.js": "application/javascript; charset=utf-8"}
        media_type = allowed.get(asset_name)
        asset_path = _PORTAL_HTML_PATH.parent / "assets" / asset_name
        if media_type is None or not asset_path.is_file():
            return JSONResponse(status_code=404, content={"error": "asset_not_found"})
        return Response(content=asset_path.read_text(encoding="utf-8"), media_type=media_type)

    @app.post("/v1/admin/prompts", response_model=None)
    def draft_prompt(
        req: CreatePromptDraftRequest,
        tok: str = Depends(require_bearer_token),
    ) -> PromptVersionRecord:
        return svc.create_prompt_draft(bearer_token=tok, system_prompt=req.system_prompt)

    @app.post("/v1/admin/prompts/{version_id}/promote", response_model=None)
    def promote_prompt(
        version_id: str,
        tok: str = Depends(require_bearer_token),
    ) -> PromptVersionRecord:
        return svc.promote_prompt_version(bearer_token=tok, version_id=version_id)

    @app.post("/v1/admin/canary", response_model=None)
    def configure_canary(
        req: ConfigureCanaryRequest,
        tok: str = Depends(require_bearer_token),
    ) -> CanaryStatusView:
        return svc.configure_canary_stage(
            bearer_token=tok,
            canary_version_id=req.canary_version_id,
            weight_pct=req.weight_pct,
        )

    @app.post("/v1/admin/secrets", response_model=None)
    def rotate_secret(
        req: RotateConnectorSecretRequest,
        tok: str = Depends(require_bearer_token),
    ) -> MaskedConnectorSecret:
        return svc.rotate_connector_secret(
            bearer_token=tok,
            connector_name=req.connector_name,
            raw_secret=req.raw_secret_value,
        )

    @app.post("/v1/admin/dual-control/secrets", response_model=None)
    def propose_dual_control(
        req: RotateConnectorSecretRequest,
        tok: str = Depends(require_bearer_token),
    ) -> DualControlProposal:
        return svc.propose_dual_control_secret_rotation(
            bearer_token=tok,
            connector_name=req.connector_name,
            raw_secret=req.raw_secret_value,
        )

    @app.post("/v1/admin/dual-control/{proposal_id}/approve", response_model=None)
    def approve_dual_control(
        proposal_id: str,
        tok: str = Depends(require_bearer_token),
    ) -> dict[str, Any]:
        prop, masked = svc.approve_dual_control_secret_rotation(
            bearer_token=tok, proposal_id=proposal_id
        )
        return {
            "proposal": prop.model_dump(mode="json"),
            "rotated_secret": masked.model_dump(mode="json"),
        }

    @app.post("/scim/v2/Groups", response_model=None)
    def scim_sync_group(
        req: SCIMGroupSyncRequest,
        tok: str = Depends(require_bearer_token),
    ) -> dict[str, int]:
        return svc.sync_scim2_group(
            bearer_token=tok,
            scim_group=req.scim_group,
            granted_document_ids=req.granted_document_ids,
        )

    @app.post("/scim/v2/Users", status_code=201, response_model=None)
    def scim_create_user(
        payload: dict[str, Any],
        tok: str = Depends(require_bearer_token),
    ) -> SCIMUserResource:
        return svc.scim_create_user(bearer_token=tok, payload=payload)

    @app.get("/scim/v2/Users", response_model=None)
    def scim_list_users(
        scim_filter: str | None = Query(default=None, alias="filter"),
        start_index: int = Query(default=1, alias="startIndex", ge=1),
        count: int = Query(default=50, ge=1, le=200),
        tok: str = Depends(require_bearer_token),
    ) -> dict[str, Any]:
        return svc.scim_list_users(
            bearer_token=tok,
            scim_filter=scim_filter,
            start_index=start_index,
            count=count,
        )

    @app.patch("/scim/v2/Users/{user_id}", response_model=None)
    def scim_patch_user(
        user_id: str,
        payload: dict[str, Any],
        tok: str = Depends(require_bearer_token),
    ) -> SCIMUserResource:
        return svc.scim_patch_user(bearer_token=tok, user_id=user_id, patch_payload=payload)

    @app.delete("/scim/v2/Users/{user_id}", response_model=None)
    def scim_delete_user(
        user_id: str,
        tok: str = Depends(require_bearer_token),
    ) -> dict[str, Any]:
        return svc.scim_delete_user(bearer_token=tok, user_id=user_id)

    @app.get("/v1/admin/config", response_model=None)
    def get_runtime_config(tok: str = Depends(require_bearer_token)) -> RuntimeTenantConfig:
        return svc.get_runtime_config(bearer_token=tok)

    @app.put("/v1/admin/config", response_model=None)
    def put_runtime_config(
        req: UpdateRuntimeConfigRequest,
        tok: str = Depends(require_bearer_token),
    ) -> RuntimeTenantConfig:
        return svc.update_runtime_config(
            bearer_token=tok,
            llm_temperature=req.llm_temperature,
            rag_min_relevance_score=req.rag_min_relevance_score,
            autonomous_po_ceiling_usd=req.autonomous_po_ceiling_usd,
            canary_max_error_rate=req.canary_max_error_rate,
            enable_local_failover=req.enable_local_failover,
            enable_uuid_pii_surrogates=req.enable_uuid_pii_surrogates,
        )

    @app.post("/v1/admin/policy/explain", response_model=None)
    def explain_policy(
        req: PolicyExplainRequest,
        tok: str = Depends(require_bearer_token),
    ) -> PolicyExplainPlanResult:
        return svc.explain_policy_access(
            bearer_token=tok,
            subject_id=req.subject_id,
            direct_groups=req.direct_groups,
            subject_clearance=req.subject_clearance,
            document_id=req.document_id,
            document_clearance_required=req.document_clearance_required,
        )

    @app.get("/v1/admin/audit/worm-export", response_model=None)
    def worm_export(tok: str = Depends(require_bearer_token)) -> dict[str, Any]:
        return svc.export_worm_audit_bundle(bearer_token=tok)

    @app.get("/v1/admin/traces", response_model=None)
    def list_traces(tok: str = Depends(require_bearer_token)) -> list[TraceSpanSummary]:
        return svc.inspect_otel_traces(bearer_token=tok)

    @app.get("/v1/admin/finops", response_model=None)
    def finops_dashboard(tok: str = Depends(require_bearer_token)) -> list[DepartmentROIReport]:
        return svc.get_finops_dashboard(bearer_token=tok)

    return app
