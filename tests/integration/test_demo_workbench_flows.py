"""Integration tests for the single-port Buyer Demo Workbench over live PostgreSQL FORCE RLS."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from aegis_core.settings import AegisServiceSettings
from runtime_host.bootstrap import create_service_app_from_env

pytestmark = pytest.mark.integration


def test_demo_workbench_all_routes_postgres_rls_and_enterprise_toggle(
    pg_rls_dsn: str,
) -> None:
    """Verify all /v1/demo/* & /ui routes on live PostgreSQL FORCE RLS + V3 toggle + reset."""
    app = create_service_app_from_env(
        "demo-workbench",
        settings_override=AegisServiceSettings(
            demo_twin_enabled=True,
            postgres_dsn=pg_rls_dsn,
        ),
    )
    with TestClient(app) as client:
        # 1. Root redirect, offline HTML UI, and static CSS/JS assets
        root_resp = client.get("/", follow_redirects=False)
        assert root_resp.status_code == 307
        assert root_resp.headers["location"] == "/ui"

        ui_resp = client.get("/ui")
        assert ui_resp.status_code == 200
        assert "Aegis" in ui_resp.text

        assert client.get("/ui/assets/demo_styles.css").status_code == 200
        assert client.get("/ui/assets/demo_app.js").status_code == 200
        assert client.get("/ui/assets/unknown.js").status_code == 404

        # 2. Overview confirms PostgreSQL FORCE RLS kernel mode & Community Core default
        ov = client.get("/v1/demo/overview").json()
        assert ov["runtime_state"]["storage_backend"] == "postgresql_force_rls"
        assert ov["runtime_state"]["enterprise_license_enabled"] is False
        assert len(ov["personas"]) == 4
        assert len(ov["scenarios"]) == 3
        assert len(ov["buyer_profiles"]) == 5

        # 3. Policy-Denied scenario in Community mode -> V3 check hits HTTP 402 boundary
        deny_comm = client.post(
            "/v1/demo/workflows/run",
            json={"scenario_id": "unauthorized_mnpi_and_blocked_vendor_denied"},
        )
        assert deny_comm.status_code == 200
        deny_body = deny_comm.json()
        assert deny_body["overall_outcome"] == "BLOCKED_BY_POLICY"
        v3_step = next(s for s in deny_body["steps"] if s["step_number"] == 4)
        assert v3_step["evidence"]["licensed"] is False
        assert v3_step["evidence"]["http_status"] == 402

        # 4. Toggle Enterprise V3 license ON -> Authorized scenario traverses GraphRAG hops!
        lic_on = client.post("/v1/demo/license-toggle", json={"enabled": True})
        assert lic_on.status_code == 200
        assert lic_on.json()["runtime_state"]["enterprise_license_enabled"] is True

        ok_ent = client.post(
            "/v1/demo/workflows/run",
            json={"scenario_id": "ma_diligence_and_po_success"},
        )
        assert ok_ent.status_code == 200
        ok_body = ok_ent.json()
        assert ok_body["overall_outcome"] == "COMPLETED_AUTHORIZED"
        rag_step = next(s for s in ok_body["steps"] if s["step_number"] == 4)
        assert rag_step["evidence"]["rls_forced"] is True
        assert rag_step["evidence"]["db_execution_role"] == "aegis_app_runtime"
        assert len(rag_step["evidence"]["v3_graph_hops"]) >= 2

        # Even with Enterprise V3 enabled, Marcus Chen traverses 0 unauthorized Chronos edges!
        deny_ent = client.post(
            "/v1/demo/workflows/run",
            json={"scenario_id": "unauthorized_mnpi_and_blocked_vendor_denied"},
        ).json()
        v3_ent_step = next(s for s in deny_ent["steps"] if s["step_number"] == 4)
        assert v3_ent_step["evidence"]["licensed"] is True
        assert v3_ent_step["evidence"]["traversed_paths"] == 0

        # 5. High-value $75,000 PO -> Four-Eyes SoD block on self-approve -> MD approve
        esc = client.post(
            "/v1/demo/workflows/run",
            json={"scenario_id": "high_value_po_human_approval_sod"},
        ).json()
        wf_id = esc["pending_workflow_id"]
        assert isinstance(wf_id, str) and wf_id.startswith("wf-po-")

        self_app = client.post(
            "/v1/demo/workflows/approve",
            json={"workflow_id": wf_id, "approver_persona": "priya.nair", "action": "approve"},
        ).json()
        assert self_app["decision_applied"] is False
        assert self_app["status"] == "BLOCKED_FOUR_EYES_SOD"

        md_app = client.post(
            "/v1/demo/workflows/approve",
            json={"workflow_id": wf_id, "approver_persona": "elena.vance", "action": "approve"},
        ).json()
        assert md_app["decision_applied"] is True
        assert md_app["status"] == "APPROVED_EXECUTED"
        assert str(md_app["sap_po_number"]).startswith("4500")

        # 6. Security evidence, Diligence register CRUD, Planner, Architecture & Admin token
        sec = client.get("/v1/demo/security-evidence")
        assert sec.status_code == 200
        assert len(sec.json()["controls"]) == 6

        dil = client.get("/v1/demo/diligence").json()
        assert "Illustrative formula" in dil["finops_illustrative"]["disclaimer"]
        updated_risks = list(dil["risks_and_questions"])
        updated_risks[0] = {**updated_risks[0], "owner": "PE Operating Partner", "status": "VALIDATED"}
        put_res = client.put("/v1/demo/diligence/risks", json={"risks": updated_risks})
        assert put_res.status_code == 200
        assert put_res.json()["risks_and_questions"][0]["owner"] == "PE Operating Partner"

        plan = client.post(
            "/v1/demo/planner",
            json={
                "buyer_profile": "data_mainframe",
                "target_pilot_clients_yr1": 5,
                "avg_pilot_weeks": 8,
                "delivery_pod_fte": 4,
                "illustrative_day_rate_usd": 1950,
            },
        )
        assert plan.status_code == 200
        assert plan.json()["buyer_profile"] == "data_mainframe"

        arch = client.get("/v1/demo/architecture")
        assert arch.status_code == 200

        adm_tok = client.get("/v1/demo/admin-token").json()["access_token"]
        worm = client.get(
            "/v1/admin/audit/worm-export",
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert worm.status_code == 200
        assert worm.json()["record_count"] >= 6

        # 7. Reset demo state restores Community tier and default risk register
        rst = client.post("/v1/demo/reset").json()
        assert rst["reset"] is True
        assert rst["runtime_state"]["enterprise_license_enabled"] is False
