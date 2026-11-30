"""AST Architectural Fitness Suite enforcing Hexagonal Rings, Port Decoupling & Test Hygiene.

Guards against architectural erosion by statically inspecting Python AST import graphs across
`packages/`, `services/`, and `tests/`, plus verifying deterministic SQLite resource lifecycles.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from finops_telemetry.engine import FinOpsTelemetryEngine
from mcp_erp_bridge.wsdl_compiler import DurableIdempotencyOutbox

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]

DOMAIN_SERVICES: frozenset[str] = frozenset(
    {
        "sso_delegation_broker",
        "airgap_verifier",
        "legacy_ingestor",
        "secure_rag_engine",
        "mcp_erp_bridge",
        "pii_unmasking_proxy",
        "temporal_approval_gate",
        "edge_triage_router",
        "finops_telemetry",
        "shadow_replay_harness",
        "arch_scoper",
        "admin_control_plane",
    }
)


def _imported_top_level_modules(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def test_aegis_core_has_zero_outward_dependencies() -> None:
    """Innermost Hexagonal Kernel (`packages/aegis_core`) must never import services, twin, or enterprise."""
    forbidden = DOMAIN_SERVICES | {"runtime_host", "services", "enterprise_twin", "aegis_enterprise"}
    violations: list[str] = []
    for py_file in sorted((REPO_ROOT / "packages" / "aegis_core").rglob("*.py")):
        bad = _imported_top_level_modules(py_file) & forbidden
        if bad:
            violations.append(f"{py_file.relative_to(REPO_ROOT)} -> {sorted(bad)}")
    assert violations == [], f"Outward kernel dependency violation: {violations}"


def test_domain_services_never_import_enterprise_twin_runtime_host_or_commercial_tier() -> None:
    """All 12 Apache-2.0 domain services must remain 100% decoupled from outer & commercial rings."""
    forbidden = {"enterprise_twin", "runtime_host", "aegis_enterprise"}
    violations: list[str] = []
    for svc in sorted(DOMAIN_SERVICES):
        for py_file in sorted((REPO_ROOT / "services" / svc).rglob("*.py")):
            bad = _imported_top_level_modules(py_file) & forbidden
            if bad:
                violations.append(f"{py_file.relative_to(REPO_ROOT)} -> {sorted(bad)}")
    assert violations == [], f"Domain service coupled to outer/commercial ring: {violations}"


def test_commercial_enterprise_tier_points_strictly_inward_to_aegis_core() -> None:
    """`enterprise/aegis_enterprise` must program strictly to `aegis_core` ports, never `enterprise_twin`."""
    forbidden = DOMAIN_SERVICES | {"runtime_host", "enterprise_twin"}
    violations: list[str] = []
    for py_file in sorted((REPO_ROOT / "enterprise" / "aegis_enterprise").rglob("*.py")):
        bad = _imported_top_level_modules(py_file) & forbidden
        if bad:
            violations.append(f"{py_file.relative_to(REPO_ROOT)} -> {sorted(bad)}")
    assert violations == [], f"Enterprise tier coupled to concrete services/twin: {violations}"


def test_peer_services_program_to_aegis_core_ports_not_concrete_implementations() -> None:
    """All 12x11 domain service pairs must communicate strictly via `aegis_core.ports`."""
    violations: list[str] = []
    for svc in sorted(DOMAIN_SERVICES):
        forbidden_peers = DOMAIN_SERVICES - {svc}
        for py_file in sorted((REPO_ROOT / "services" / svc).rglob("*.py")):
            bad_peers = _imported_top_level_modules(py_file) & forbidden_peers
            if bad_peers:
                violations.append(f"{py_file.relative_to(REPO_ROOT)} -> {sorted(bad_peers)}")
    assert violations == [], f"Peer service coupling violation (must use aegis_core.ports): {violations}"


def test_production_modules_respect_single_responsibility_loc_ceiling() -> None:
    """Guard against God-Class / God-Module erosion: every production module stays <= 500 LOC."""
    oversized: list[str] = []
    for base in ("packages", "services", "enterprise"):
        for py_file in sorted((REPO_ROOT / base).rglob("*.py")):
            line_count = len(py_file.read_text(encoding="utf-8").splitlines())
            if line_count > 500:
                oversized.append(f"{py_file.relative_to(REPO_ROOT)} ({line_count} LOC > 500)")
    assert oversized == [], f"God-module cohesion ceiling exceeded: {oversized}"


def test_http_route_layers_respect_law_of_demeter() -> None:
    """HTTP route/app modules must invoke Tell-Don't-Ask facades (`svc.do()`), not `svc.inner.do()`."""
    forbidden_inner_collaborators = {
        "silent_health",
        "billing_meter",
        "budget_governor",
        "anomaly_detector",
        "canary",
        "dual_control",
        "scim",
    }
    violations: list[str] = []
    for py_file in sorted((REPO_ROOT / "services").rglob("*.py")):
        if py_file.name not in ("app.py", "engine.py"):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Attribute)
                and isinstance(node.func.value.value, ast.Name)
                and node.func.value.value.id != "self"
                and node.func.value.attr in forbidden_inner_collaborators
            ):
                violations.append(
                    f"{py_file.relative_to(REPO_ROOT)}:{node.lineno} "
                    f"({node.func.value.value.id}.{node.func.value.attr}.{node.func.attr})"
                )
    assert violations == [], f"Law of Demeter violation in HTTP transport layer: {violations}"


def test_three_tier_test_directory_hygiene() -> None:
    """`tests/` root must contain zero loose `test_*.py` files; all belong in unit/integration/system."""
    loose_tests = sorted(p.name for p in (REPO_ROOT / "tests").glob("test_*.py"))
    assert loose_tests == [], f"Loose root test files found outside tier directories: {loose_tests}"


def test_deterministic_sqlite_resource_context_managers(tmp_path: Path) -> None:
    """Verify `DurableIdempotencyOutbox` and `FinOpsTelemetryEngine` close cleanly via `with`."""
    outbox_db = tmp_path / "outbox_ctx.sqlite3"
    with DurableIdempotencyOutbox(outbox_db) as outbox:
        outbox.put("idem-ctx-1", "fp-sha256", {"po_number": "4500099999"})
        assert outbox.get("idem-ctx-1") == ("fp-sha256", {"po_number": "4500099999"})

    finops_db = tmp_path / "finops_ctx.sqlite3"
    with FinOpsTelemetryEngine(db_path=finops_db) as engine:
        engine.configure_budget("meridian-fin", "SEC_OPS", 250.0)
        gate = engine.evaluate_budget_gate(
            tenant_id="meridian-fin",
            cost_center="SEC_OPS",
            requested_model_id="gpt-5-enterprise",
            estimated_cost_usd=10.0,
        )
        assert gate.decision == "ALLOW_REQUESTED_MODEL"
