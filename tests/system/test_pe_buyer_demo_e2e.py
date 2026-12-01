"""System E2E tests for the PE Buyer & Operating-Partner Guided Demo over live TCP uvicorn."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from aegis_core.settings import AegisServiceSettings
from runtime_host.bootstrap import create_service_app_from_env

pytestmark = pytest.mark.system

REPO_ROOT = Path(__file__).resolve().parents[2]


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_system_pe_buyer_guided_walkthrough_and_start_demo_smoke_over_tcp(
    pg_rls_dsn: str,
) -> None:
    """Verify live TCP uvicorn 6-step buyer walkthrough + 1-command start_demo --smoke-check."""
    # 1. Verify `python -m scripts.start_demo --smoke-check` subprocess
    env = {
        **os.environ,
        "PYTHONPATH": "packages:services:enterprise:.",
        "AEGIS_POSTGRES_DSN": pg_rls_dsn,
    }
    smoke_proc = subprocess.run(
        [sys.executable, "-m", "scripts.start_demo", "--smoke-check"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )
    assert smoke_proc.returncode == 0, f"start_demo --smoke-check failed: {smoke_proc.stderr}"

    # 2. Boot real localhost TCP uvicorn server for `demo-workbench`
    app = create_service_app_from_env(
        "demo-workbench",
        settings_override=AegisServiceSettings(
            demo_twin_enabled=True,
            postgres_dsn=pg_rls_dsn,
        ),
    )
    port = _free_tcp_port()
    base_url = f"http://127.0.0.1:{port}"
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, name="aegis-buyer-demo-tcp", daemon=True)
    thread.start()
    try:
        ready = False
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{base_url}/healthz", timeout=0.5).status_code == 200:
                    ready = True
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.05)
        assert ready is True, f"Timed out waiting for demo-workbench at {base_url}"

        with httpx.Client(base_url=base_url, timeout=10.0) as cli:
            # Step 1: Overview + UI + Static Assets
            ui_html = cli.get("/ui").text
            assert "demo_styles.css" in ui_html and "demo_app.js" in ui_html
            assert cli.get("/ui/assets/demo_styles.css").status_code == 200
            assert cli.get("/ui/assets/demo_app.js").status_code == 200

            ov = cli.get("/v1/demo/overview").json()
            assert ov["runtime_state"]["storage_backend"] == "postgresql_force_rls"

            # Step 2: Run all 3 workflows + Four-Eyes SoD live approval
            s1 = cli.post(
                "/v1/demo/workflows/run", json={"scenario_id": "ma_diligence_and_po_success"}
            ).json()
            assert s1["overall_outcome"] == "COMPLETED_AUTHORIZED"

            s2 = cli.post(
                "/v1/demo/workflows/run",
                json={"scenario_id": "unauthorized_mnpi_and_blocked_vendor_denied"},
            ).json()
            assert s2["overall_outcome"] == "BLOCKED_BY_POLICY"

            s3 = cli.post(
                "/v1/demo/workflows/run",
                json={"scenario_id": "high_value_po_human_approval_sod"},
            ).json()
            wf_id = s3["pending_workflow_id"]
            assert (
                cli.post(
                    "/v1/demo/workflows/approve",
                    json={"workflow_id": wf_id, "approver_persona": "priya.nair", "action": "approve"},
                ).json()["decision_applied"]
                is False
            )
            assert (
                cli.post(
                    "/v1/demo/workflows/approve",
                    json={"workflow_id": wf_id, "approver_persona": "elena.vance", "action": "approve"},
                ).json()["decision_applied"]
                is True
            )

            # Steps 3-6: Security Evidence, Diligence, 5-Profile Planner, Architecture & Reset
            assert len(cli.get("/v1/demo/security-evidence").json()["controls"]) == 6
            assert len(cli.get("/v1/demo/diligence").json()["sections"]) == 5
            plan_md = cli.post(
                "/v1/demo/planner",
                json={
                    "buyer_profile": "cybersecurity_identity",
                    "target_pilot_clients_yr1": 4,
                    "avg_pilot_weeks": 6,
                    "delivery_pod_fte": 4,
                    "illustrative_day_rate_usd": 1800,
                },
            ).json()["markdown_export"]
            assert "30" in plan_md and "60" in plan_md and "90" in plan_md
            assert cli.get("/v1/demo/architecture").json()["airgap_bundle_verification"]["all_passed"] is True
            assert cli.post("/v1/demo/reset").json()["reset"] is True

        # 3. Also verify Node.js TypeScript AegisBuyerDemoClient against live TCP server
        node_bin = shutil.which("node") or "/opt/homebrew/bin/node"
        ts_inline = (
            f"import {{ AegisBuyerDemoClient }} from './apps/admin_portal/src/demo_sdk.ts';"
            f"const c = new AegisBuyerDemoClient('{base_url}');"
            f"const ov = await c.getOverview();"
            f"if (ov.personas.length < 4) throw new Error('bad personas');"
            f"const pl = await c.generateOperatingPlan({{"
            f" buyer_profile: 'ai_managed_services',"
            f" target_pilot_clients_yr1: 4,"
            f" avg_pilot_weeks: 6,"
            f" delivery_pod_fte: 4,"
            f" illustrative_day_rate_usd: 1800 }});"
            f"if (!pl.markdown_export.includes('90')) throw new Error('bad plan');"
            f"await c.resetDemoState();"
            f"console.log('LIVE_BUYER_DEMO_TS_OK');"
        )
        node_proc = subprocess.run(
            [node_bin, "--experimental-strip-types", "--input-type=module", "-e", ts_inline],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20.0,
            check=False,
        )
        assert node_proc.returncode == 0, f"Live TS Buyer SDK failed: {node_proc.stderr}"
        assert "LIVE_BUYER_DEMO_TS_OK" in node_proc.stdout
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
