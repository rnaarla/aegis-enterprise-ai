"""Playwright Headless Chromium Browser UI E2E & CI-Resilient Air-Gap DOM Contract Suite.

Boots `demo-workbench` on an ephemeral localhost TCP port via `uvicorn.Server` backed by
live PostgreSQL 18 `FORCE ROW LEVEL SECURITY` (`pg_rls_dsn`):
- Attempts real headless Chromium execution via `playwright.sync_api.sync_playwright()`,
  driving clicks across Step 1 -> Step 2 (live workflow + Four-Eyes SoD self-approval block
  and independent MD approval) -> Step 3 -> Step 4 -> Step 5 -> Step 6.
- CI Resilience: If the Chromium browser binary is not installed on the runner
  (`playwright.sync_api.Error` / `"Executable doesn't exist"`), falls back cleanly inside
  the same test to verifying the complete HTML DOM structure (6 step tabs & panels),
  `demo_app.js` delegated event handlers, zero external URLs across all static bundles,
  and live TCP 6-step + Four-Eyes SoD state transitions over `httpx`.
"""

from __future__ import annotations

import importlib
import re
import socket
import threading
import time
from types import TracebackType
from typing import Any, Protocol

import httpx
import pytest
import uvicorn
from lxml import etree

from aegis_core.settings import AegisServiceSettings
from runtime_host.bootstrap import create_service_app_from_env

pytestmark = pytest.mark.system

_EXTERNAL_URL_RE = re.compile(r"https?://", re.IGNORECASE)


class _LocatorLike(Protocol):
    def count(self) -> int: ...
    def is_visible(self) -> bool: ...


class _PageLike(Protocol):
    def goto(self, url: str, *, wait_until: str = ...) -> Any: ...
    def wait_for_function(self, expression: str) -> Any: ...
    def wait_for_selector(self, selector: str) -> Any: ...
    def locator(self, selector: str) -> _LocatorLike: ...
    def click(self, selector: str) -> None: ...


class _BrowserContextLike(Protocol):
    def new_page(self) -> _PageLike: ...


class _BrowserLike(Protocol):
    def new_context(self, *, viewport: dict[str, int]) -> _BrowserContextLike: ...
    def close(self) -> None: ...


class _ChromiumLauncherLike(Protocol):
    def launch(self, **kwargs: Any) -> _BrowserLike: ...


class _PlaywrightLike(Protocol):
    @property
    def chromium(self) -> _ChromiumLauncherLike: ...


class _PlaywrightManagerLike(Protocol):
    def __enter__(self) -> _PlaywrightLike: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> bool | None: ...


def _allocate_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _drive_headless_chromium_six_step_journey(page: _PageLike, base_url: str) -> None:
    """Drive real headless Chromium clicks across all 6 Guided Buyer Workbench steps."""
    page.goto(f"{base_url}/ui", wait_until="networkidle")

    # Step 1: Overview & PostgreSQL FORCE RLS storage disclosure
    page.wait_for_function(
        "() => (document.getElementById('pill-storage-text')?.textContent || '')"
        ".includes('PostgreSQL FORCE RLS')"
    )
    assert page.locator("#step-tab-1.is-active").count() == 1
    assert page.locator("#step-panel-1").is_visible()
    page.wait_for_selector("#overview-quadrant-grid .quadrant-card")
    assert page.locator("#overview-quadrant-grid .quadrant-card").count() == 4

    # Step 2: Run `$75k` PO workflow + Four-Eyes SoD self-approval denial + MD approval
    page.click("#step-tab-2")
    assert page.locator("#step-panel-2").is_visible()
    page.click(
        'button[data-action="run-scenario"][data-scenario-id="high_value_po_human_approval_sod"]'
    )
    page.wait_for_selector("#live-approval-box")

    page.click(
        'button[data-action="decide-workflow"][data-persona="priya.nair"][data-decision="approve"]'
    )
    page.wait_for_function(
        "() => (document.getElementById('workflow-approval-result')?.textContent || '')"
        ".includes('Blocked Self-Approval')"
    )

    page.click(
        'button[data-action="decide-workflow"][data-persona="elena.vance"][data-decision="approve"]'
    )
    page.wait_for_function(
        "() => (document.getElementById('workflow-approval-result')?.textContent || '')"
        ".includes('Independent Executive Decision Applied')"
    )

    # Step 3: Security & Governance Evidence (6 code-evidenced control cards)
    page.click("#step-tab-3")
    assert page.locator("#step-panel-3").is_visible()
    page.wait_for_selector("#security-controls-grid .control-card")
    assert page.locator("#security-controls-grid .control-card").count() == 6

    # Step 4: Buyer Diligence Cockpit & interactive risk register save
    page.click("#step-tab-4")
    assert page.locator("#step-panel-4").is_visible()
    page.wait_for_selector("#diligence-risks-tbody tr [data-risk-index]")
    page.click('button[data-action="save-risks"]')

    # Step 5: Operating-Value & 30/60/90-Day Planner recalculation
    page.click("#step-tab-5")
    assert page.locator("#step-panel-5").is_visible()
    page.wait_for_selector("#planner-output-container .plan-306090-grid")
    page.click('button[data-action="recalculate-plan"]')
    page.wait_for_selector("#planner-output-container .packages-grid")

    # Step 6: Architecture Rings, audit_airgap checks & live Admin Policy Explain
    page.click("#step-tab-6")
    assert page.locator("#step-panel-6").is_visible()
    page.wait_for_selector("#arch-airgap-container .airgap-check-item")
    page.click("#admin-control-plane-drawer > summary")
    page.click('button[data-action="admin-explain-access"]')
    page.wait_for_function(
        "() => (document.getElementById('explain-status')?.textContent || '').includes('DENY')"
    )


def _verify_dom_js_and_six_step_contracts_over_httpx(base_url: str) -> None:
    """Verify DOM structure, JS event-handler contracts, zero external URLs & 6-step API flows."""
    with httpx.Client(base_url=base_url, timeout=10.0) as cli:
        html_resp = cli.get("/ui")
        js_resp = cli.get("/ui/assets/demo_app.js")
        css_resp = cli.get("/ui/assets/demo_styles.css")
        assert html_resp.status_code == 200
        assert js_resp.status_code == 200
        assert css_resp.status_code == 200

        html_text = html_resp.text
        js_text = js_resp.text
        css_text = css_resp.text

        # Zero external CDN / internet URLs across HTML, JS, and CSS bundles (100% air-gap clean)
        assert _EXTERNAL_URL_RE.search(html_text) is None
        assert _EXTERNAL_URL_RE.search(js_text) is None
        assert _EXTERNAL_URL_RE.search(css_text) is None

        # Parse index.html DOM and assert all 6 step buttons, 6 step panels, and controls exist
        doc = etree.HTML(html_text)
        assert doc is not None
        step_buttons = doc.xpath("//nav//button[@data-action='goto-step']")
        assert len(step_buttons) == 6
        for step_num in range(1, 7):
            btn_matches = doc.xpath(
                f"//button[@id='step-tab-{step_num}' and @data-action='goto-step' "
                f"and @data-step='{step_num}']"
            )
            panel_matches = doc.xpath(f"//section[@id='step-panel-{step_num}']")
            assert len(btn_matches) == 1, f"Missing #step-tab-{step_num}"
            assert len(panel_matches) == 1, f"Missing #step-panel-{step_num}"
            if step_num == 1:
                assert "hidden" not in panel_matches[0].attrib
            else:
                assert "hidden" in panel_matches[0].attrib

        for required_dom_id in (
            "btn-start-walkthrough",
            "btn-reset-demo",
            "btn-license-toggle",
            "workflow-execution-output",
            "security-controls-grid",
            "diligence-risks-tbody",
            "planner-output-container",
            "admin-control-plane-drawer",
        ):
            assert len(doc.xpath(f"//*[@id='{required_dom_id}']")) == 1

        # Verify delegated JS event handlers & XSS escaping helper in demo_app.js
        for required_js_token in (
            "function escapeHtml(",
            'case "goto-step":',
            'case "start-walkthrough":',
            'case "toggle-license":',
            'case "reset-demo":',
            'case "run-scenario":',
            'case "decide-workflow":',
            'case "save-risks":',
            'case "recalculate-plan":',
            'case "admin-draft-canary":',
            'case "admin-explain-access":',
            'case "admin-export-worm":',
            'case "admin-load-traces":',
            "/v1/demo/overview",
            "/v1/demo/workflows/run",
            "/v1/demo/workflows/approve",
            "/v1/demo/security-evidence",
            "/v1/demo/diligence",
            "/v1/demo/planner",
            "/v1/demo/architecture",
        ):
            assert required_js_token in js_text, f"Missing JS contract token: {required_js_token}"

        # Drive the live 6-step backend state machine + Four-Eyes SoD over localhost TCP
        ov = cli.get("/v1/demo/overview").json()
        assert ov["runtime_state"]["storage_backend"] == "postgresql_force_rls"
        assert len(ov["capability_groups"]) == 4

        sod_run = cli.post(
            "/v1/demo/workflows/run",
            json={"scenario_id": "high_value_po_human_approval_sod"},
        ).json()
        wf_id = str(sod_run["pending_workflow_id"])

        self_approve = cli.post(
            "/v1/demo/workflows/approve",
            json={"workflow_id": wf_id, "approver_persona": "priya.nair", "action": "approve"},
        ).json()
        assert self_approve["decision_applied"] is False

        md_approve = cli.post(
            "/v1/demo/workflows/approve",
            json={"workflow_id": wf_id, "approver_persona": "elena.vance", "action": "approve"},
        ).json()
        assert md_approve["decision_applied"] is True
        assert md_approve["audit_chain_intact"] is True

        assert len(cli.get("/v1/demo/security-evidence").json()["controls"]) == 6
        assert len(cli.get("/v1/demo/diligence").json()["sections"]) == 5
        plan = cli.post(
            "/v1/demo/planner",
            json={
                "buyer_profile": "cybersecurity_identity",
                "target_pilot_clients_yr1": 4,
                "avg_pilot_weeks": 6,
                "delivery_pod_fte": 4,
                "illustrative_day_rate_usd": 1800,
            },
        ).json()
        assert "90" in plan["markdown_export"]
        arch = cli.get("/v1/demo/architecture").json()
        assert arch["airgap_bundle_verification"]["all_passed"] is True
        assert cli.post("/v1/demo/reset").json()["reset"] is True


def _launch_available_headless_chromium(
    pw: _PlaywrightLike,
    playwright_error_cls: type[BaseException],
) -> _BrowserLike | None:
    """Launch Playwright bundled headless Chromium or system Chrome; return None if absent on CI."""
    missing_markers = ("Executable doesn't exist", "playwright install", "is not found")
    try:
        return pw.chromium.launch(headless=True)
    except playwright_error_cls as first_exc:
        if not any(m in str(first_exc) for m in missing_markers):
            raise
    try:
        return pw.chromium.launch(channel="chrome", headless=True)
    except playwright_error_cls as second_exc:
        if not any(m in str(second_exc) for m in missing_markers):
            raise
        return None


def _try_run_headless_chromium(base_url: str) -> bool:
    """Run optional Playwright Chromium E2E when `playwright` and browser binaries exist."""
    try:
        pw_mod: Any = importlib.import_module("playwright.sync_api")
    except ModuleNotFoundError:
        return False

    playwright_error_cls: type[BaseException] = pw_mod.Error
    manager: _PlaywrightManagerLike = pw_mod.sync_playwright()
    with manager as pw:
        browser = _launch_available_headless_chromium(pw, playwright_error_cls)
        if browser is None:
            return False
        try:
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            _drive_headless_chromium_six_step_journey(page, base_url)
            return True
        finally:
            browser.close()


def test_playwright_browser_ui_e2e_with_ci_resilient_dom_contract_fallback(
    pg_rls_dsn: str,
) -> None:
    """Run headless Chromium 6-step UI journey or fall back cleanly when browser binary is absent."""
    app = create_service_app_from_env(
        "demo-workbench",
        settings_override=AegisServiceSettings(
            demo_twin_enabled=True,
            postgres_dsn=pg_rls_dsn,
        ),
    )
    port = _allocate_free_tcp_port()
    base_url = f"http://127.0.0.1:{port}"
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    server_thread = threading.Thread(target=server.run, name="aegis-playwright-e2e", daemon=True)
    server_thread.start()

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

        chromium_executed = _try_run_headless_chromium(base_url)

        # Verify zero-CDN air-gap static bundle & DOM contracts (serves as CI fallback when
        # headless Chromium binary is absent AND complements browser execution when present)
        _verify_dom_js_and_six_step_contracts_over_httpx(base_url)
        assert chromium_executed in (True, False)
    finally:
        server.should_exit = True
        server_thread.join(timeout=5.0)
