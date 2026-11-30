"""Shift-left SRE & Security policy gates for CI, Docker, Compose RLS, and lockfile hygiene.

Prevents production-breaking infrastructure regressions (INF-01, INF-09, INF-11, INF-16)
from passing unit CI without requiring external cloud APIs or a running Docker daemon.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import cast

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
DOCKERFILE_PATH = REPO_ROOT / "deploy" / "docker" / "Dockerfile"
DOCKERIGNORE_PATH = REPO_ROOT / ".dockerignore"
INIT_NON_SUPERUSER_SQL_PATH = REPO_ROOT / "deploy" / "docker" / "init-non-superuser.sql"
COMPOSE_DEV_PATH = REPO_ROOT / "deploy" / "docker-compose.yml"
COMPOSE_DESIGN_PARTNER_PATH = REPO_ROOT / "deploy" / "docker-compose.design-partner.yml"
REQUIREMENTS_LOCK_PATH = REPO_ROOT / "requirements.lock"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"

ACTION_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")


def _parse_dockerfile_stages(dockerfile_text: str) -> dict[str, list[str]]:
    """Join line-continued Dockerfile instructions and group them by stage alias."""
    logical_lines: list[str] = []
    buffer = ""
    for raw_line in dockerfile_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].strip() + " "
        else:
            buffer += stripped
            logical_lines.append(buffer.strip())
            buffer = ""
    if buffer.strip():
        logical_lines.append(buffer.strip())

    stages: dict[str, list[str]] = {}
    current_stage = "_preamble"
    for instruction in logical_lines:
        upper = instruction.upper()
        if upper.startswith("FROM "):
            parts = instruction.split()
            current_stage = parts[3] if len(parts) >= 4 and parts[2].upper() == "AS" else parts[1]
            stages[current_stage] = [instruction]
        else:
            stages.setdefault(current_stage, []).append(instruction)
    return stages


def _load_yaml_mapping(path: Path) -> dict[object, object]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict), f"Expected YAML mapping in {path}"
    return cast(dict[object, object], loaded)


def test_ci_workflow_enforces_40_char_action_shas_pr_only_cancel_and_zero_cost_guard() -> None:
    """Asserts INF-11 & INF-16 controls on .github/workflows/ci.yml."""
    workflow = _load_yaml_mapping(CI_WORKFLOW_PATH)

    concurrency = workflow.get("concurrency")
    assert isinstance(concurrency, dict), "ci.yml must define top-level concurrency control"
    cancel_expr = concurrency.get("cancel-in-progress")
    assert not isinstance(cancel_expr, bool), "cancel-in-progress must not be hardcoded to boolean true/false"
    assert isinstance(cancel_expr, str)
    assert "pull_request" in cancel_expr, "cancel-in-progress must trigger strictly on pull_request events"
    assert "main" not in cancel_expr, "main branch pushes must queue in order and never cancel in-flight runs"

    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict) and len(jobs) >= 1, "ci.yml must define at least one verification job"

    uses_values: list[str] = []
    all_run_scripts: list[str] = []

    for job_id, job_spec_obj in jobs.items():
        assert isinstance(job_spec_obj, dict), f"Job {job_id!r} must be a mapping"
        assert job_spec_obj.get("if") == "github.event.repository.private == false", (
            f"Job {job_id!r} must enforce $0.00 public-repo cost guard"
        )
        assert job_spec_obj.get("runs-on") == "ubuntu-latest", (
            f"Job {job_id!r} must run strictly on free ubuntu-latest public runners"
        )

        steps = job_spec_obj.get("steps")
        assert isinstance(steps, list) and len(steps) > 0, f"Job {job_id!r} must define steps"
        for step in steps:
            assert isinstance(step, dict)
            if "uses" in step:
                uses_val = step["uses"]
                assert isinstance(uses_val, str)
                assert ACTION_SHA_PIN_RE.match(uses_val), (
                    f"Unpinned or non-40-char SHA GitHub Action in {job_id!r}: {uses_val!r}"
                )
                uses_values.append(uses_val)
            if "run" in step and isinstance(step["run"], str):
                all_run_scripts.append(step["run"])

    assert len(uses_values) >= 5, "Expected all 5 setup/checkout GitHub Actions to be SHA-pinned"
    combined_runs = "\n".join(all_run_scripts)
    assert "requirements.lock" in combined_runs, "ci.yml must install pinned dependencies from requirements.lock"
    assert "docker build --target prod-runtime -f deploy/docker/Dockerfile ." in combined_runs, (
        "ci.yml must verify prod-runtime Docker container build"
    )


def test_dockerfile_prod_runtime_is_rootless_fail_closed_and_excludes_enterprise_twin() -> None:
    """Asserts INF-01, INF-09 & INF-16 controls on deploy/docker/Dockerfile."""
    stages = _parse_dockerfile_stages(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    assert "builder" in stages, "Dockerfile must define a builder stage"
    assert "prod-runtime" in stages, "Dockerfile must define a prod-runtime target"
    assert "demo-twin" in stages, "Dockerfile must define an isolated demo-twin target"

    for non_demo_stage in ("builder", "prod-runtime"):
        for instruction in stages[non_demo_stage]:
            if instruction.upper().startswith("COPY "):
                assert "enterprise_twin" not in instruction, (
                    f"Stage {non_demo_stage!r} must NEVER copy enterprise_twin: {instruction}"
                )
                assert "tests" not in instruction.split(), (
                    f"Stage {non_demo_stage!r} must NEVER copy test suites: {instruction}"
                )

    prod_instructions = stages["prod-runtime"]
    prod_joined = "\n".join(prod_instructions)

    assert "apt-get upgrade -y" in prod_joined, "prod-runtime must apply OS security patches via apt-get upgrade -y"
    assert "--no-install-recommends" in prod_joined, "prod-runtime apt-get install must use --no-install-recommends"
    assert "tesseract-ocr" in prod_joined, "prod-runtime must install tesseract-ocr for air-gapped OCR parity"
    assert "ca-certificates" in prod_joined, "prod-runtime must install ca-certificates"
    assert "/var/lib/apt/lists/*" in prod_joined, "prod-runtime must clean /var/lib/apt/lists/*"
    assert "scripts/run_vpc_chaos_gameday.py" in prod_joined, (
        "prod-runtime must copy scripts/run_vpc_chaos_gameday.py for Kubernetes GameDay jobs"
    )

    user_directives = [ins for ins in prod_instructions if ins.upper().startswith("USER ")]
    assert user_directives and user_directives[-1] == "USER 65532:65532", (
        f"prod-runtime must run rootless as USER 65532:65532, got {user_directives!r}"
    )

    assert 'AEGIS_DEMO_TWIN_ENABLED="false"' in prod_joined, (
        'prod-runtime must set ENV AEGIS_DEMO_TWIN_ENABLED="false"'
    )
    assert 'AEGIS_PORT="8080"' in prod_joined, 'prod-runtime must set ENV AEGIS_PORT="8080"'
    assert "STOPSIGNAL SIGTERM" in prod_instructions, "prod-runtime must declare STOPSIGNAL SIGTERM"

    cmd_directives = [ins for ins in prod_instructions if ins.upper().startswith("CMD ")]
    assert len(cmd_directives) == 1
    assert "${AEGIS_PORT:-8080}" in cmd_directives[0], "CMD must honor dynamic ${AEGIS_PORT:-8080}"
    assert "--timeout-graceful-shutdown 25" in cmd_directives[0], "CMD must set --timeout-graceful-shutdown 25"

    demo_instructions = stages["demo-twin"]
    assert demo_instructions[0] == "FROM prod-runtime AS demo-twin", "demo-twin must extend prod-runtime"
    demo_users = [ins for ins in demo_instructions if ins.upper().startswith("USER ")]
    assert demo_users and demo_users[-1] == "USER 65532:65532", "demo-twin must preserve rootless USER 65532:65532"


def test_compose_enforces_non_superuser_rls_runtime_role() -> None:
    """Asserts INF-09 PostgreSQL NOBYPASSRLS runtime separation in Docker Compose & init SQL."""
    sql_text = INIT_NON_SUPERUSER_SQL_PATH.read_text(encoding="utf-8")
    assert "aegis_migrator" in sql_text
    assert "aegis_service_user" in sql_text
    assert "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS" in sql_text
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON TABLE" in sql_text

    for compose_path in (COMPOSE_DEV_PATH, COMPOSE_DESIGN_PARTNER_PATH):
        compose_doc = _load_yaml_mapping(compose_path)
        services = compose_doc.get("services")
        assert isinstance(services, dict)
        pg_service = services.get("postgres-rls")
        assert isinstance(pg_service, dict), f"{compose_path.name} must define postgres-rls"
        volumes = pg_service.get("volumes")
        assert isinstance(volumes, list)
        volume_strs = [str(v) for v in volumes]
        assert any("init-non-superuser.sql:/docker-entrypoint-initdb.d/002_" in v for v in volume_strs), (
            f"{compose_path.name} postgres-rls must mount init-non-superuser.sql after 001_rls_schema.sql"
        )

    dp_doc = _load_yaml_mapping(COMPOSE_DESIGN_PARTNER_PATH)
    dp_services = cast(dict[str, object], dp_doc["services"])
    runtime_checked = 0
    for svc_name, svc_cfg_obj in dp_services.items():
        assert isinstance(svc_cfg_obj, dict)
        env = svc_cfg_obj.get("environment")
        if not isinstance(env, dict) or "AEGIS_POSTGRES_DSN" not in env:
            continue
        runtime_checked += 1
        dsn = str(env["AEGIS_POSTGRES_DSN"])
        assert "aegis_migrator" not in dsn, (
            f"Runtime service {svc_name!r} must NOT connect as PostgreSQL superuser aegis_migrator: {dsn}"
        )
        assert dsn.startswith("postgresql://aegis_service_user:"), (
            f"Runtime service {svc_name!r} must connect as NOBYPASSRLS role aegis_service_user: {dsn}"
        )
        assert str(env.get("AEGIS_DEMO_TWIN_ENABLED")).lower() == "false", (
            f"Runtime service {svc_name!r} must disable demo twin in design-partner topology"
        )
        build_cfg = svc_cfg_obj.get("build")
        assert isinstance(build_cfg, dict) and build_cfg.get("target") == "prod-runtime", (
            f"Runtime service {svc_name!r} must explicitly target prod-runtime Docker stage"
        )

    assert runtime_checked >= 2, "Expected both sso-delegation-broker and secure-rag-engine runtime DSNs to be checked"


def test_dockerignore_excludes_secrets_venv_git_caches_and_state() -> None:
    """Asserts INF-16 build-context hygiene in .dockerignore."""
    assert DOCKERIGNORE_PATH.is_file(), ".dockerignore must exist at repository root"
    entries = {
        line.strip()
        for line in DOCKERIGNORE_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    required_exclusions = {
        ".git",
        ".venv",
        ".env*",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".coverage",
        "node_modules",
        "deploy/terraform/**/.terraform",
        "*.sqlite*",
        "__pycache__",
    }
    missing = required_exclusions - entries
    assert not missing, f".dockerignore is missing mandatory exclusions: {sorted(missing)}"

    forbidden_exclusions = {"packages", "services", "enterprise", "pyproject.toml", "requirements.lock"}
    accidentally_ignored = forbidden_exclusions & entries
    assert not accidentally_ignored, f".dockerignore must not exclude production inputs: {sorted(accidentally_ignored)}"


def test_requirements_lock_pins_complete_direct_dependencies_without_local_editable() -> None:
    """Asserts INF-16 deterministic lockfile coverage against pyproject.toml."""
    pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    project_tbl = cast(dict[str, object], pyproject["project"])
    direct_deps = list(cast(list[str], project_tbl["dependencies"]))
    opt_deps = cast(dict[str, list[str]], project_tbl.get("optional-dependencies", {}))
    dev_deps = list(opt_deps.get("dev", []))

    locked_versions: dict[str, Version] = {}
    for raw_line in REQUIREMENTS_LOCK_PATH.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        assert not line.startswith("-e "), f"Editable requirement forbidden in requirements.lock: {line}"
        req = Requirement(line)
        cname = canonicalize_name(req.name)
        assert cname != "aegis-enterprise-ai", "Local package aegis-enterprise-ai must not appear in requirements.lock"
        specs = list(req.specifier)
        assert len(specs) == 1 and specs[0].operator == "==", (
            f"Every requirements.lock entry must use exact == version pinning: {line}"
        )
        locked_versions[cname] = Version(specs[0].version)

    for raw_req in [*direct_deps, *dev_deps]:
        req = Requirement(raw_req)
        cname = canonicalize_name(req.name)
        assert cname in locked_versions, f"Direct dependency {cname!r} missing from requirements.lock"
        spec_set: SpecifierSet = req.specifier
        assert spec_set.contains(locked_versions[cname], prereleases=True), (
            f"Locked {cname}=={locked_versions[cname]} violates pyproject.toml specifier {spec_set}"
        )
        if cname == "psycopg" and "binary" in {canonicalize_name(e) for e in req.extras}:
            assert "psycopg-binary" in locked_versions, "psycopg[binary] requires psycopg-binary in requirements.lock"
