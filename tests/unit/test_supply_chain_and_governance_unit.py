"""Unit verification suite for Supply-Chain SBOM, License Gate & GitHub Governance (Track 1C).

Verifies CycloneDX 1.5 SBOM determinism across all 49 Python + npm locked dependencies,
fail-closed strong-copyleft rejection (`AGPL`, `SSPL`, `GPL`), SHA-pinned `$0.00` release
workflows, Dependabot, CODEOWNERS, PR template, SECURITY.md, CONTRIBUTING.md, and CHANGELOG.md.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from scripts.generate_sbom_and_license_report import (
    CATEGORY_PERMISSIVE,
    CATEGORY_STRONG_COPYLEFT,
    CATEGORY_WEAK_COPYLEFT,
    CYCLONEDX_FILENAME,
    LICENSE_REPORT_FILENAME,
    DependencyComponent,
    assert_no_copyleft_contamination,
    classify_spdx_expression,
)
from scripts.generate_sbom_and_license_report import (
    main as sbom_main,
)

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SBOM_SCRIPT_PATH = REPO_ROOT / "scripts" / "generate_sbom_and_license_report.py"
SBOM_DIR = REPO_ROOT / "sbom"
CYCLONEDX_PATH = SBOM_DIR / CYCLONEDX_FILENAME
LICENSE_REPORT_PATH = SBOM_DIR / LICENSE_REPORT_FILENAME
REQUIREMENTS_LOCK_PATH = REPO_ROOT / "requirements.lock"
NPM_LOCK_PATH = REPO_ROOT / "apps" / "admin_portal" / "package-lock.json"
DEPENDABOT_PATH = REPO_ROOT / ".github" / "dependabot.yml"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"
PR_TEMPLATE_PATH = REPO_ROOT / ".github" / "pull_request_template.md"
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
SECURITY_MD_PATH = REPO_ROOT / "SECURITY.md"
CONTRIBUTING_MD_PATH = REPO_ROOT / "CONTRIBUTING.md"
CHANGELOG_MD_PATH = REPO_ROOT / "CHANGELOG.md"

ACTION_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")


def _load_yaml_dict(path: Path) -> dict[object, object]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict), f"Expected YAML mapping in {path}"
    return cast(dict[object, object], loaded)


def test_sbom_generator_script_respects_loc_ascii_and_stdlib_only_constraints() -> None:
    """Asserts <= 320 LOC, ASCII-only source text, and zero non-stdlib imports."""
    source = SBOM_SCRIPT_PATH.read_text(encoding="utf-8")
    loc = len(source.splitlines())
    assert loc <= 320, f"generate_sbom_and_license_report.py exceeds 320 LOC ceiling: {loc}"
    non_ascii = [ch for ch in source if ord(ch) >= 128]
    assert non_ascii == [], f"Non-ASCII characters found in SBOM generator: {non_ascii!r}"

    tree = ast.parse(source, filename=str(SBOM_SCRIPT_PATH))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported_roots.add(node.module.split(".")[0])

    non_stdlib = imported_roots - sys.stdlib_module_names - {"__future__"}
    assert non_stdlib == set(), f"SBOM generator must use strictly Python stdlib, got: {sorted(non_stdlib)}"


def test_sbom_generator_check_mode_parity_and_drift_detection(tmp_path: Path) -> None:
    """Verifies committed SBOM/report pass `--check` and tampered/missing files fail closed."""
    assert sbom_main(["--output-dir", str(SBOM_DIR), "--check"]) == 0

    # Missing output directory fails --check
    assert sbom_main(["--output-dir", str(tmp_path / "missing"), "--check"]) == 1

    # Fresh generation into tmp_path matches committed files byte-for-byte
    assert sbom_main(["--output-dir", str(tmp_path)]) == 0
    assert (tmp_path / CYCLONEDX_FILENAME).read_text(encoding="utf-8") == CYCLONEDX_PATH.read_text(encoding="utf-8")
    assert (tmp_path / LICENSE_REPORT_FILENAME).read_text(encoding="utf-8") == LICENSE_REPORT_PATH.read_text(
        encoding="utf-8"
    )
    assert sbom_main(["--output-dir", str(tmp_path), "--check"]) == 0

    # Drift / tampering fails --check with exit code 1
    (tmp_path / LICENSE_REPORT_FILENAME).write_text('{"tampered": true}\n', encoding="utf-8")
    assert sbom_main(["--output-dir", str(tmp_path), "--check"]) == 1


def test_cyclonedx_1_5_structure_and_all_49_python_plus_npm_packages_accounted_for() -> None:
    """Verifies CycloneDX 1.5 fields and 100% coverage of requirements.lock + package-lock.json."""
    sbom_doc = cast(dict[str, Any], json.loads(CYCLONEDX_PATH.read_text(encoding="utf-8")))
    assert sbom_doc["bomFormat"] == "CycloneDX"
    assert sbom_doc["specVersion"] == "1.5"
    assert sbom_doc["version"] == 1

    meta_comp = cast(dict[str, Any], sbom_doc["metadata"]["component"])
    assert meta_comp["name"] == "aegis-enterprise-ai"
    assert meta_comp["version"] == "0.3.1"
    assert meta_comp["purl"] == "pkg:generic/aegis-enterprise-ai@0.3.1"

    expected_pypi: dict[str, str] = {}
    for raw_line in REQUIREMENTS_LOCK_PATH.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        pkg, ver = line.split("==", 1)
        expected_pypi[pkg.strip().lower()] = ver.strip()
    assert len(expected_pypi) == 49, f"Expected 49 Python packages in requirements.lock, got {len(expected_pypi)}"

    npm_lock = cast(dict[str, Any], json.loads(NPM_LOCK_PATH.read_text(encoding="utf-8")))
    expected_npm: dict[str, str] = {}
    for pkg_path, info in cast(dict[str, Any], npm_lock["packages"]).items():
        if pkg_path and "node_modules/" in pkg_path and isinstance(info, dict):
            name = str(info.get("name") or pkg_path.split("node_modules/")[-1])
            expected_npm[name] = str(info["version"])
    assert len(expected_npm) >= 1 and expected_npm.get("typescript") == "6.0.3"

    components = cast(list[dict[str, Any]], sbom_doc["components"])
    assert len(components) == len(expected_pypi) + len(expected_npm)

    purls = [str(c["purl"]) for c in components]
    assert purls == sorted(purls), "CycloneDX components must be deterministically sorted by purl"

    observed_pypi: dict[str, str] = {}
    observed_npm: dict[str, str] = {}
    for comp in components:
        assert comp["type"] == "library"
        purl = str(comp["purl"])
        if purl.startswith("pkg:pypi/"):
            observed_pypi[str(comp["name"])] = str(comp["version"])
        elif purl.startswith("pkg:npm/"):
            observed_npm[str(comp["name"])] = str(comp["version"])
        else:
            pytest.fail(f"Unexpected purl scheme: {purl}")

        licenses = cast(list[dict[str, Any]], comp["licenses"])
        assert len(licenses) == 1
        first_lic = licenses[0]
        lic_str = (
            str(first_lic["expression"])
            if "expression" in first_lic
            else str(cast(dict[str, Any], first_lic["license"])["id"])
        )
        assert lic_str and lic_str.upper() != "UNKNOWN"

    assert observed_pypi == expected_pypi
    assert observed_npm == expected_npm

    report_doc = cast(dict[str, Any], json.loads(LICENSE_REPORT_PATH.read_text(encoding="utf-8")))
    assert report_doc["policy"]["status"] == "COMPLIANT"
    assert report_doc["policy"]["zero_strong_copyleft_verified"] is True
    summary = cast(dict[str, Any], report_doc["summary"])
    assert summary["pypi_components"] == 49
    assert summary["npm_components"] == len(expected_npm)
    assert summary["by_category"][CATEGORY_STRONG_COPYLEFT] == 0
    assert summary["by_category"]["UNKNOWN_UNAPPROVED"] == 0

    by_name = {str(c["name"]): c for c in cast(list[dict[str, Any]], report_doc["components"])}
    for weak_pkg in ("psycopg", "psycopg-binary", "certifi", "pathspec"):
        assert by_name[weak_pkg]["category"] == CATEGORY_WEAK_COPYLEFT
    assert by_name["fastapi"]["category"] == CATEGORY_PERMISSIVE
    assert by_name["typescript"]["category"] == CATEGORY_PERMISSIVE


@pytest.mark.parametrize(
    ("bad_pkg", "bad_license"),
    [
        ("agpl-contaminant", "AGPL-3.0"),
        ("agpl-spdx", "AGPL-3.0-only"),
        ("sspl-db-driver", "SSPL-1.0"),
        ("gpl2-viral-lib", "GPL-2.0-only"),
        ("gpl3-viral-lib", "GPL-3.0-only"),
        ("busl-source-avail", "BUSL-1.1"),
        ("mystery-pkg", "UNKNOWN"),
    ],
)
def test_copyleft_gate_rejects_agpl_sspl_gpl_and_unknown_components(bad_pkg: str, bad_license: str) -> None:
    """Asserts synthetic AGPL/SSPL/GPL/BUSL/UNKNOWN components raise PermissionError."""
    synthetic_dc = DependencyComponent(
        ecosystem="pypi",
        name=bad_pkg,
        version="1.0.0",
        purl=f"pkg:pypi/{bad_pkg}@1.0.0",
        license_spdx=bad_license,
        category=classify_spdx_expression(bad_license),
        metadata_source="synthetic",
    )
    with pytest.raises(PermissionError, match=bad_pkg):
        assert_no_copyleft_contamination([synthetic_dc])

    synthetic_cdx_dict: dict[str, Any] = {
        "type": "library",
        "name": bad_pkg,
        "version": "1.0.0",
        "purl": f"pkg:pypi/{bad_pkg}@1.0.0",
        "licenses": [{"license": {"id": bad_license}}],
    }
    with pytest.raises(PermissionError, match=bad_pkg):
        assert_no_copyleft_contamination([synthetic_cdx_dict])


def test_dependabot_config_covers_all_four_ecosystems_weekly() -> None:
    """Validates .github/dependabot.yml v2 ecosystems and weekly schedule."""
    doc = _load_yaml_dict(DEPENDABOT_PATH)
    assert doc.get("version") == 2
    updates = doc.get("updates")
    assert isinstance(updates, list)

    ecosystems: dict[tuple[str, str], str] = {}
    for entry in updates:
        assert isinstance(entry, dict)
        eco = str(entry["package-ecosystem"])
        directory = str(entry["directory"])
        schedule = entry.get("schedule")
        assert isinstance(schedule, dict)
        ecosystems[(eco, directory)] = str(schedule.get("interval"))

    expected = {
        ("pip", "/"): "weekly",
        ("npm", "/apps/admin_portal"): "weekly",
        ("docker", "/deploy/docker"): "weekly",
        ("github-actions", "/"): "weekly",
    }
    assert ecosystems == expected


def test_codeowners_and_pr_template_enforce_review_and_zero_trust_checklists() -> None:
    """Validates .github/CODEOWNERS paths and .github/pull_request_template.md gates."""
    owners_map: dict[str, list[str]] = {}
    for raw_line in CODEOWNERS_PATH.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        owners_map[parts[0]] = parts[1:]

    required_patterns = (
        "*",
        "/packages/aegis_core/",
        "/enterprise/",
        "/deploy/terraform/",
        "/deploy/helm/",
        "/.github/workflows/",
    )
    for pattern in required_patterns:
        assert "@rnaarla" in owners_map.get(pattern, []), f"CODEOWNERS missing @rnaarla on {pattern}"

    pr_text = PR_TEMPLATE_PATH.read_text(encoding="utf-8")
    assert "test_architectural_boundaries.py" in pr_text
    assert "FORCE RLS" in pr_text or "FORCE ROW LEVEL SECURITY" in pr_text
    assert "down-migration" in pr_text.lower()
    assert "requirements.lock" in pr_text
    assert "generate_sbom_and_license_report" in pr_text
    assert "Signed-off-by" in pr_text


def test_release_workflow_enforces_40_char_shas_zero_cost_guard_and_tag_triggers() -> None:
    """Validates .github/workflows/release.yml $0.00 cost guard, SHA pinning, and triggers."""
    workflow = _load_yaml_dict(RELEASE_WORKFLOW_PATH)
    triggers_obj = workflow.get("on", workflow.get(True))
    assert isinstance(triggers_obj, dict), "release.yml must declare push tag and workflow_dispatch triggers"
    push_cfg = triggers_obj.get("push")
    assert isinstance(push_cfg, dict) and push_cfg.get("tags") == ["v*.*.*"]
    assert "workflow_dispatch" in triggers_obj

    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict) and len(jobs) >= 1
    pinned_actions: list[str] = []

    for job_id, job_spec in jobs.items():
        assert isinstance(job_spec, dict)
        assert job_spec.get("if") == "github.event.repository.private == false", (
            f"Release job {job_id!r} must enforce $0.00 public-repo guard"
        )
        assert job_spec.get("runs-on") == "ubuntu-latest", (
            f"Release job {job_id!r} must run on ubuntu-latest"
        )
        steps = job_spec.get("steps")
        assert isinstance(steps, list) and len(steps) > 0
        for step in steps:
            assert isinstance(step, dict)
            if "uses" in step:
                uses_val = str(step["uses"])
                assert ACTION_SHA_PIN_RE.match(uses_val), f"Non-40-char SHA action in release.yml: {uses_val!r}"
                pinned_actions.append(uses_val)
            if "run" in step and isinstance(step["run"], str):
                assert "${{" not in step["run"], "Pass GitHub expressions via env:, never inline in run: scripts"

    assert len(pinned_actions) >= 4


def test_security_contributing_and_changelog_documents_cover_mandatory_policies() -> None:
    """Validates SECURITY.md, CONTRIBUTING.md, and CHANGELOG.md governance content."""
    sec_text = SECURITY_MD_PATH.read_text(encoding="utf-8")
    for required_sec in (
        "0.3.x",
        "Critical <= 48h",
        "High <= 7d",
        "Medium <= 30d",
        "Low <= 90d",
        "docs/RUNBOOK_BREAK_GLASS_AND_DR.md",
        "SOC 2",
        "penetration test",
    ):
        assert required_sec in sec_text, f"SECURITY.md missing required disclosure: {required_sec!r}"

    contrib_text = CONTRIBUTING_MD_PATH.read_text(encoding="utf-8")
    for required_contrib in (
        "git commit -s",
        "Signed-off-by:",
        "<= 500",
        "Hexagonal",
        "make verify-all",
    ):
        assert required_contrib in contrib_text, f"CONTRIBUTING.md missing required rule: {required_contrib!r}"

    changelog_text = CHANGELOG_MD_PATH.read_text(encoding="utf-8")
    assert "Keep a Changelog" in changelog_text
    for release_hdr in ("## [0.3.1]", "## [0.3.0]", "## [0.2.0]", "## [0.1.0]"):
        assert release_hdr in changelog_text, f"CHANGELOG.md missing version section {release_hdr!r}"

    # Enforce lockstep SemVer across pyproject.toml, Chart.yaml, zarf.yaml, and SBOM generator
    import tomllib

    pyproject_ver = str(
        tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    )
    chart_doc = cast(
        dict[str, Any],
        yaml.safe_load((REPO_ROOT / "deploy" / "helm" / "aegis" / "Chart.yaml").read_text(encoding="utf-8")),
    )
    zarf_doc = cast(
        dict[str, Any],
        yaml.safe_load((REPO_ROOT / "deploy" / "zarf" / "zarf.yaml").read_text(encoding="utf-8")),
    )
    assert pyproject_ver == "0.3.1"
    assert str(chart_doc["version"]) == pyproject_ver
    assert str(chart_doc["appVersion"]) == pyproject_ver
    assert str(zarf_doc["metadata"]["version"]) == pyproject_ver
    assert str(zarf_doc["components"][0]["charts"][0]["version"]) == pyproject_ver

    # Enforce OSI-permissive Valkey 8.0 (BSD-3-Clause) over RSALv2/SSPLv1 Redis >=7.4 in self-hosted manifests
    for rel_manifest in (
        "deploy/docker-compose.yml",
        "deploy/docker-compose.demo.yml",
        "deploy/docker-compose.design-partner.yml",
        "deploy/docker-compose.interop.yml",
        "deploy/zarf/zarf.yaml",
    ):
        txt = (REPO_ROOT / rel_manifest).read_text(encoding="utf-8")
        assert "redis:7.4" not in txt, f"{rel_manifest} must use BSD-3-Clause valkey:8.0 instead of redis:7.4"
        assert "valkey/valkey:8.0-alpine" in txt


def test_local_k8s_gke_parity_preflight_renders_workload_identity_and_non_twin_pods() -> None:
    """Verifies $0 GKE-parity Helm overlay renders 8 UID-65532 pods & GKE WI ServiceAccounts."""
    from scripts.run_local_k8s_gke_demo import main as gke_local_main

    assert gke_local_main(["--preflight-only"]) == 0
