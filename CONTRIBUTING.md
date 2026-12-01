# Contributing to Aegis Enterprise AI

Thank you for contributing to **Aegis Enterprise AI**. Every pull request is gated by deterministic static analysis, Hexagonal boundary enforcement, supply-chain license verification, and live PostgreSQL `FORCE RLS` integration tests.

---

## 1. Developer Environment Setup

### Prerequisites
- **Python `>= 3.12`** (`3.13+` recommended matching CI and `deploy/docker/Dockerfile`)
- **Node.js `22+`** (for the TypeScript `6.0.3` strict Admin Control Plane SDK in `apps/admin_portal/`)
- **PostgreSQL `16–18`** (`initdb` / `pg_ctl` on `PATH` for ephemeral Unix-socket `FORCE RLS` integration & system tests)
- **IaC & Lint Tooling:** `ruff`, `helm`, `terraform`, and optionally `actionlint`

### Bootstrap
```bash
# 1. Create an isolated virtual environment and install exact pinned dependencies
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.lock
.venv/bin/pip install --no-deps -e .
.venv/bin/pip check

# 2. Install locked TypeScript dependencies for Project 12 Admin Portal
npm --prefix apps/admin_portal ci

# 3. Verify CycloneDX 1.5 SBOM and zero-strong-copyleft compliance
PYTHONPATH=packages:services:enterprise:. .venv/bin/python -m scripts.generate_sbom_and_license_report --check
```

---

## 2. Intellectual Property Cleanliness & Developer Certificate of Origin (DCO)

### Mandatory `Signed-off-by` (`git commit -s`)
Every commit MUST carry a **Developer Certificate of Origin (DCO v1.1)** sign-off trailer certifying that you authored the contribution or have the legal right to submit it under the applicable repository license:

```bash
git commit -s -m "feat(secure-rag): add deterministic citation span check"
```

This appends:
```text
Signed-off-by: Jane Doe <jane.doe@example.com>
```

### IP Cleanliness & Open-Core Licensing Rules
1. **Zero Employer / Third-Party Encumbrance:** Never submit proprietary, NDA-restricted, or unlicensed third-party code, customer datasets, or credentials.
2. **Zero Strong/Network Copyleft Contamination:** Dependencies declaring `AGPL`, `SSPL`, `GPL-2.0-only`, `GPL-3.0-only`, `BUSL`, or unapproved/unknown licenses are strictly forbidden and blocked automatically by `scripts/generate_sbom_and_license_report.py`.
3. **Open-Core Directory Boundary:**
   - Contributions under `packages/`, `services/`, `enterprise_twin/`, `apps/`, `benchmarks/`, `scripts/`, `tests/`, and `deploy/` are licensed under **Apache License 2.0** (`LICENSE`).
   - Files under `enterprise/` are governed exclusively by `enterprise/LICENSE.ENTERPRISE` (`NOTICE`).

---

## 3. Hexagonal Architecture Rings & `<= 500` LOC OOAD Rules

`tests/unit/test_architectural_boundaries.py` statically parses the Python AST of every module on every test run and enforces:

1. **Concentric Inward-Only Dependency Rings:**
   - **Inner Kernel (`packages/aegis_core/`):** Zero outward imports to `services/*`, `runtime_host`, `enterprise/*`, or `enterprise_twin/*`.
   - **Middle Ring (`services/<12_domain_modules>/`):** Zero peer-to-peer concrete service imports (`12x11` isolation — communicate strictly through `aegis_core.ports` `Protocol` interfaces) and zero imports from `runtime_host`, `enterprise/*`, or `enterprise_twin/*`.
   - **Commercial Open-Core Ring (`enterprise/aegis_enterprise/`):** Programs strictly inward against `aegis_core` ports; zero imports from concrete domain services or `enterprise_twin/*`.
   - **Outer Composition Root (`services/runtime_host/`, `scripts/`, `enterprise_twin/`):** Wires concrete adapters at process startup.
2. **Single-Responsibility Cohesion Ceiling (`<= 500` LOC):**
   - Every production `.py` file in `packages/`, `services/`, and `enterprise/` MUST remain **`<= 500` lines of code**. Extract focused collaborators rather than growing God modules.
3. **Law of Demeter at HTTP Transport Boundaries:**
   - FastAPI route layers (`app.py`, `engine.py`) invoke Tell-Don't-Ask domain facades (`service.execute(...)`) instead of chaining through internal attributes (`service.inner.do(...)`).
4. **Three-Tier Test Hygiene:**
   - Place all tests inside `tests/unit/`, `tests/integration/`, or `tests/system/` with an explicit module-level `pytestmark = pytest.mark.<tier>` declaration (`0` loose `tests/test_*.py` files).
5. **Scope Honesty:**
   - Never represent simulated digital-twin adapters (`enterprise_twin/`) as live external cloud/GPU integrations, and always report exact verification scope.

---

## 4. Supply-Chain & Lockfile Maintenance

Whenever adding or updating a dependency:
1. Pin the exact resolved version (`pkg==x.y.z`) in `requirements.lock` (or `apps/admin_portal/package-lock.json`).
2. Regenerate `sbom/aegis-cyclonedx-1.5.sbom.json` and `sbom/license-compliance-report.json`:
   ```bash
   PYTHONPATH=packages:services:enterprise:. .venv/bin/python -m scripts.generate_sbom_and_license_report
   ```
3. Pin any GitHub Actions `uses:` step in `.github/workflows/*.yml` to a verified 40-character commit SHA and preserve `if: github.event.repository.private == false` + `runs-on: ubuntu-latest`.

---

## 5. Mandatory Pre-PR Gate (`make verify-all`)

Before opening or updating a pull request, run the full repository verification gate:

```bash
make verify-all
PYTHONPATH=packages:services:enterprise:. .venv/bin/python -m scripts.generate_sbom_and_license_report --check
```

`make verify-all` executes:
- `mypy --strict` across `packages`, `services`, `enterprise`, `enterprise_twin`, `benchmarks`, `scripts`, and `tests`
- `tsc --noEmit` + TypeScript Admin Portal runtime verification (`apps/admin_portal/`)
- `ruff check` (including Bandit `S` security rules and `RUF` lint rules)
- Strict `helm lint` across all Helm deployment profiles (`values.yaml`, `values-demo.yaml`, `values-prod-airgap.yaml`, `values-design-partner.yaml`)
- `terraform validate` across `aws_airgap_vpc`, `azure_gov_enclave`, and `design_partner_aws_vpc`
- 8-service production-mode (`AEGIS_DEMO_TWIN_ENABLED=false`) boot verification, VPC chaos GameDay verification, and all 3 `pytest` tiers (`>= 95%` statement coverage gate)
