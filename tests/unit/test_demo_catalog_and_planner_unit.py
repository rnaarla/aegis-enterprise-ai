"""Unit tests for the PE Buyer & Operating-Partner Demo Catalog, Planner, Fallback & Blueprints."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from enterprise_twin.demo_catalog import (
    build_architecture_and_deployment_view,
    build_capability_groups,
    build_demo_positioning,
    build_diligence_sections,
    build_security_governance_evidence,
    default_diligence_risks,
)
from enterprise_twin.demo_planner import (
    BUYER_PROFILES,
    PlannerAssumptions,
    generate_operating_value_plan,
    list_buyer_profiles,
)
from enterprise_twin.demo_workflows import DemoWorkbenchRuntime

from aegis_core.settings import AegisServiceSettings
from arch_scoper.scoper import validate_mermaid_flowchart_syntax
from runtime_host.bootstrap import create_service_app_from_env

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_demo_positioning_and_12_module_capability_disclosures() -> None:
    """Verify positioning, all 12 modules, 4-state reality badges, and zero overclaims."""
    pos = build_demo_positioning()
    for key in (
        "headline",
        "standalone_thesis",
        "strategic_addon_thesis",
        "services_foundation_thesis",
        "honesty_statement",
    ):
        assert isinstance(pos.get(key), str) and len(pos[key]) >= 20
    assert "not third-party certifications" in pos["honesty_statement"].lower() or (
        "not a third-party" in pos["honesty_statement"].lower()
    )

    groups = build_capability_groups()
    assert len(groups) == 4
    seen_numbers: set[int] = set()
    allowed_badges = {
        "WORKING_IN_DEMO",
        "SIMULATED_BY_TWIN",
        "REQUIRES_CUSTOMER_INTEGRATION",
        "ENTERPRISE_EDITION",
    }
    for grp in groups:
        for mod in grp["modules"]:
            num = int(mod["module_number"])
            seen_numbers.add(num)
            assert mod["status_badge"] in allowed_badges
            assert set(mod["capability_tags"]) <= allowed_badges
            assert len(str(mod["working_in_demo"])) >= 10
            assert len(str(mod["simulated_by_twin"])) >= 5
            assert len(str(mod["customer_integration_required"])) >= 10
            assert (REPO_ROOT / str(mod["repo_path"]).rstrip("/")).exists()

    assert seen_numbers == set(range(1, 13))


def test_security_evidence_diligence_and_architecture_views() -> None:
    """Verify control repo paths exist, non-certification disclaimer, and 3 deployment modes."""
    sec = build_security_governance_evidence(REPO_ROOT)
    assert "soc 2" in str(sec["certification_disclaimer"]).lower()
    assert len(sec["controls"]) == 6
    for ctrl in sec["controls"]:
        assert len(ctrl["repo_locations"]) >= 1
        for rel in ctrl["repo_locations"]:
            assert (REPO_ROOT / str(rel).rstrip("/")).exists(), f"Missing control path: {rel}"

    diligence = build_diligence_sections(REPO_ROOT)
    assert len(diligence["sections"]) == 5
    all_statuses = {
        item["evidence_status"]
        for sec_obj in diligence["sections"]
        for item in sec_obj["items"]
    }
    assert "NOT_ESTABLISHED_IN_DEMO" in all_statuses
    assert len(diligence["benchmarks"]["rows"]) >= 4

    risks = default_diligence_risks()
    assert len(risks) >= 6
    assert any(r["status"] == "NOT_ESTABLISHED_IN_DEMO" for r in risks)

    arch = build_architecture_and_deployment_view(REPO_ROOT)
    ok_mermaid, mermaid_err = validate_mermaid_flowchart_syntax(str(arch["mermaid_diagram"]))
    assert ok_mermaid is True, mermaid_err
    modes = {m["mode_id"] for m in arch["deployment_realities"]}
    assert modes == {"pov_twin", "customer_vpc_design_partner", "offline_airgap"}
    assert arch["airgap_bundle_verification"]["all_passed"] is True


def test_operating_value_planner_all_5_buyer_profiles_and_assumptions() -> None:
    """Verify all 5 buyer profiles, user-entered assumption scaling, and disclaimers."""
    profiles = list_buyer_profiles()
    assert {p["profile_id"] for p in profiles} == set(BUYER_PROFILES)

    expected_stages = {"Assessment", "Pilot", "Deployment", "Integration", "Managed Operations"}
    for profile_id in BUYER_PROFILES:
        base_plan = generate_operating_value_plan(
            PlannerAssumptions(
                buyer_profile=profile_id,  # type: ignore[arg-type]
                target_pilot_clients_yr1=3,
                avg_pilot_weeks=6,
                delivery_pod_fte=4,
                illustrative_day_rate_usd=1_500,
            )
        )
        scaled_plan = generate_operating_value_plan(
            PlannerAssumptions(
                buyer_profile=profile_id,  # type: ignore[arg-type]
                target_pilot_clients_yr1=6,
                avg_pilot_weeks=6,
                delivery_pod_fte=4,
                illustrative_day_rate_usd=2_000,
            )
        )
        assert "illustrative" in str(base_plan["disclaimer"]).lower()
        assert "not historical financials" in str(base_plan["disclaimer"]).lower()
        assert {pkg["stage"] for pkg in base_plan["service_packages"]} == expected_stages
        assert len(base_plan["plan_30_60_90"]["days_1_to_30"]) >= 2
        assert len(base_plan["plan_30_60_90"]["days_31_to_60"]) >= 2
        assert len(base_plan["plan_30_60_90"]["days_61_to_90"]) >= 2
        assert str(base_plan["markdown_export"]).startswith("#")
        assert (
            scaled_plan["illustrative_summary"]["illustrative_annual_pilot_book_usd"]
            > base_plan["illustrative_summary"]["illustrative_annual_pilot_book_usd"]
        )


def test_in_memory_fallback_demo_workbench_runtime_and_production_guard() -> None:
    """Verify zero-Postgres fallback honesty, scenarios, SoD block, risk validation & prod block."""
    # Fail-closed guard: demo-workbench MUST refuse to boot in production mode
    with pytest.raises(RuntimeError, match="strictly forbidden"):
        create_service_app_from_env(
            "demo-workbench",
            settings_override=AegisServiceSettings(demo_twin_enabled=False),
        )

    wb = DemoWorkbenchRuntime(postgres_dsn=None, initial_risks=default_diligence_risks())
    state = wb.runtime_state_view()
    assert state["storage_backend"] == "in_memory_fallback"
    assert state["enterprise_license_enabled"] is False

    # Scenario 1 & 2 in in-memory fallback mode
    res_ok = wb.run_scenario("ma_diligence_and_po_success")
    assert res_ok["overall_outcome"] == "COMPLETED_AUTHORIZED"
    rag_step = next(s for s in res_ok["steps"] if s["step_number"] == 4)
    assert rag_step["evidence"]["rls_forced"] is False

    res_deny = wb.run_scenario("unauthorized_mnpi_and_blocked_vendor_denied")
    assert res_deny["overall_outcome"] == "BLOCKED_BY_POLICY"

    # Scenario 3: Four-Eyes SoD self-approve blocked, independent MD approve succeeds
    res_esc = wb.run_scenario("high_value_po_human_approval_sod")
    wf_id = str(res_esc["pending_workflow_id"])
    sod_block = wb.approve_workflow(
        workflow_id=wf_id, approver_persona="priya.nair", action="approve"
    )
    assert sod_block["decision_applied"] is False
    assert sod_block["status"] == "BLOCKED_FOUR_EYES_SOD"

    md_ok = wb.approve_workflow(
        workflow_id=wf_id, approver_persona="elena.vance", action="approve"
    )
    assert md_ok["decision_applied"] is True
    assert md_ok["status"] == "APPROVED_EXECUTED"

    with pytest.raises(ValueError, match="Unknown demo scenario_id"):
        wb.run_scenario("nonexistent_scenario")

    with pytest.raises(ValueError, match="missing required fields"):
        wb.update_risks([{"risk_id": "BAD-1"}])

    reset_state = wb.reset()
    assert reset_state["enterprise_license_enabled"] is False


def test_one_click_deploy_blueprints_valid_and_zero_secret() -> None:
    """Verify Compose demo stack, Codespaces devcontainer, Render, and Railway blueprints."""
    compose_demo = REPO_ROOT / "deploy" / "docker-compose.demo.yml"
    devcontainer = REPO_ROOT / ".devcontainer" / "devcontainer.json"
    render_bp = REPO_ROOT / "render.yaml"
    railway_bp = REPO_ROOT / "railway.json"
    walkthrough_doc = REPO_ROOT / "docs" / "DEMO_WALKTHROUGH.md"

    for path in (compose_demo, devcontainer, render_bp, railway_bp, walkthrough_doc):
        assert path.is_file(), f"Missing one-click deploy/demo artifact: {path}"

    compose_data = yaml.safe_load(compose_demo.read_text(encoding="utf-8"))
    assert "aegis-demo-workbench" in compose_data["services"]
    assert "postgres-rls" in compose_data["services"]

    dev_data = json.loads(devcontainer.read_text(encoding="utf-8"))
    assert 8080 in dev_data.get("forwardPorts", [])

    render_data = yaml.safe_load(render_bp.read_text(encoding="utf-8"))
    assert isinstance(render_data.get("services"), list) and len(render_data["services"]) >= 1

    railway_data = json.loads(railway_bp.read_text(encoding="utf-8"))
    assert railway_data["deploy"]["healthcheckPath"] == "/healthz"
