"""Single-Port Guided Buyer & Operating-Partner Demo Workbench (`AEGIS_DEMO_TWIN_ENABLED=true`).

Lives strictly in the Outer Composition Ring (`services/runtime_host/`), composing
`ControlPlaneService` with `DemoWorkbenchRuntime`, `demo_catalog`, and `demo_planner`
while failing closed (`RuntimeError`) if ever invoked with `AEGIS_DEMO_TWIN_ENABLED=false`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from aegis_core.settings import AegisServiceSettings

_REPO_ROOT = Path(__file__).resolve().parents[2]


class LicenseToggleRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool


class RunDemoWorkflowRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    scenario_id: str = Field(min_length=3, max_length=128)


class ApproveDemoWorkflowRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    workflow_id: str = Field(min_length=4, max_length=128)
    approver_persona: str = Field(min_length=3, max_length=64)
    action: Literal["approve", "reject"] = "approve"


class UpdateDiligenceRisksRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    risks: list[dict[str, str]]


class RunValuePlannerRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    buyer_profile: Literal[
        "cybersecurity_identity",
        "cloud_platform",
        "data_mainframe",
        "enterprise_integrator",
        "ai_managed_services",
    ] = "cybersecurity_identity"
    target_pilot_clients_yr1: int = Field(default=4, ge=1, le=100)
    avg_pilot_weeks: int = Field(default=6, ge=2, le=52)
    delivery_pod_fte: int = Field(default=4, ge=1, le=50)
    illustrative_day_rate_usd: int = Field(default=1800, ge=200, le=10000)


def build_demo_workbench_app(settings: AegisServiceSettings) -> FastAPI:
    """Build single-port buyer diligence & 12-module demo workbench (`demo_twin_enabled=True`)."""
    if not settings.demo_twin_enabled:
        raise RuntimeError(
            "demo-workbench is strictly forbidden when AEGIS_DEMO_TWIN_ENABLED=false"
        )

    from enterprise_twin.demo_catalog import (
        build_architecture_and_deployment_view,
        build_capability_groups,
        build_demo_positioning,
        build_diligence_sections,
        build_security_governance_evidence,
        default_diligence_risks,
    )
    from enterprise_twin.demo_planner import (
        PlannerAssumptions,
        generate_operating_value_plan,
        list_buyer_profiles,
    )
    from enterprise_twin.demo_workflows import DemoWorkbenchRuntime

    from admin_control_plane.app import create_admin_control_plane_app

    wb = DemoWorkbenchRuntime(
        postgres_dsn=settings.postgres_dsn,
        initial_risks=default_diligence_risks(),
    )
    app = create_admin_control_plane_app(wb.control_plane)
    app.title = "Aegis Enterprise AI - Buyer Diligence & Guided Demo Workbench"
    app.state.demo_workbench = wb

    @app.get("/", include_in_schema=False)
    def root_redirect() -> RedirectResponse:
        return RedirectResponse(url="/ui", status_code=307)

    @app.get("/v1/demo/overview")
    def demo_overview() -> dict[str, Any]:
        return {
            "positioning": build_demo_positioning(),
            "runtime_state": wb.runtime_state_view(),
            "capability_groups": build_capability_groups(),
            "personas": wb.list_personas(),
            "scenarios": wb.list_scenarios(),
            "buyer_profiles": list_buyer_profiles(),
        }

    @app.post("/v1/demo/license-toggle")
    def toggle_enterprise_license(req: LicenseToggleRequest) -> dict[str, Any]:
        return {"runtime_state": wb.set_enterprise_license(req.enabled)}

    @app.post("/v1/demo/workflows/run")
    def run_demo_workflow(req: RunDemoWorkflowRequest) -> dict[str, Any]:
        return wb.run_scenario(req.scenario_id)

    @app.post("/v1/demo/workflows/approve")
    def approve_demo_workflow(req: ApproveDemoWorkflowRequest) -> dict[str, Any]:
        return wb.approve_workflow(
            workflow_id=req.workflow_id,
            approver_persona=req.approver_persona,
            action=req.action,
        )

    @app.get("/v1/demo/security-evidence")
    def demo_security_evidence() -> dict[str, Any]:
        payload = build_security_governance_evidence(_REPO_ROOT)
        payload["runtime_state"] = wb.runtime_state_view()
        return payload

    @app.get("/v1/demo/diligence")
    def demo_diligence() -> dict[str, Any]:
        base = build_diligence_sections(_REPO_ROOT)
        roi_cards = [
            r.model_dump(mode="json")
            for r in wb.finops.department_roi_reports("meridian-fin")
        ]
        return {
            **base,
            "finops_illustrative": {
                "disclaimer": (
                    "Illustrative formula applied to synthetic demo telemetry events -- "
                    "NOT audited customer savings, margin, revenue, or ROI."
                ),
                "departments": roi_cards,
            },
            "risks_and_questions": wb.get_risks(),
        }

    @app.put("/v1/demo/diligence/risks")
    def put_diligence_risks(req: UpdateDiligenceRisksRequest) -> dict[str, Any]:
        return {"risks_and_questions": wb.update_risks(req.risks)}

    @app.post("/v1/demo/planner")
    def run_value_planner(req: RunValuePlannerRequest) -> dict[str, Any]:
        return generate_operating_value_plan(PlannerAssumptions.model_validate(req.model_dump()))

    @app.get("/v1/demo/architecture")
    def demo_architecture() -> dict[str, Any]:
        return build_architecture_and_deployment_view(_REPO_ROOT)

    @app.post("/v1/demo/reset")
    def reset_demo_workbench() -> dict[str, Any]:
        state = wb.reset()
        return {"reset": True, "runtime_state": state}

    @app.get("/v1/demo/admin-token")
    def issue_demo_admin_token() -> dict[str, Any]:
        return wb.mint_demo_admin_token()

    return app
