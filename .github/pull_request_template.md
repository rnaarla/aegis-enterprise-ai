## Summary & Bounded Context

- **Affected Module(s) / Ring:** <!-- e.g., packages/aegis_core, services/secure_rag_engine, enterprise/aegis_enterprise, deploy/helm -->
- **Motivation & Linked Issue / ADR:**

---

## Mandatory Engineering & Zero-Trust Verification Gates

### 1. Hexagonal Architecture Ring & Cohesion Check (`tests/unit/test_architectural_boundaries.py`)
- [ ] `packages/aegis_core/` introduces **zero outward imports** to `services/*`, `runtime_host`, `enterprise/*`, or `enterprise_twin/*`.
- [ ] All 12 Apache-2.0 domain services (`services/*`) communicate strictly via `aegis_core.ports` (`0` peer-to-peer concrete service imports and `0` imports from `enterprise/*` or `enterprise_twin/*`).
- [ ] Every production `.py` module across `packages/`, `services/`, and `enterprise/` remains **`<= 500` LOC** and HTTP route layers honor Tell-Don't-Ask facades.

### 2. PostgreSQL `FORCE RLS`, Non-Superuser Runtime & Down-Migration Safety Check
- [ ] Every tenant-scoped PostgreSQL table enforces `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` (`AS PERMISSIVE` + `AS RESTRICTIVE` guard) and executes under `NOBYPASSRLS` runtime roles (`aegis_app_runtime` / `aegis_service_user`).
- [ ] Any DDL or schema change follows forward-compatible **Expand -> Migrate -> Contract** sequencing, documents explicit down-migration / rollback safety per `docs/RUNBOOK_BREAK_GLASS_AND_DR.md`, and preserves immutable `audit_ledger` WORM rows (`0` `UPDATE`/`DELETE`/`TRUNCATE` paths).

### 3. Supply-Chain, Deterministic Lockfile & Zero-Copyleft SBOM Check
- [ ] Any Python or TypeScript dependency update pins exact versions in `requirements.lock` (`==`) and/or `apps/admin_portal/package-lock.json`.
- [ ] `sbom/aegis-cyclonedx-1.5.sbom.json` and `sbom/license-compliance-report.json` are regenerated and verified clean via `.venv/bin/python -m scripts.generate_sbom_and_license_report --check` (**zero** `AGPL`, `SSPL`, or `GPL` contamination).
- [ ] Any `.github/workflows/*.yml` modification pins every `uses:` action to a verified 40-character commit SHA and preserves `if: github.event.repository.private == false` + `runs-on: ubuntu-latest`.

### 4. Scope Honesty, Zero-Overclaim & DCO Sign-Off Check
- [ ] Documentation, UI labels, and comments clearly distinguish live in-repo kernel primitives from Meridian PoV twin simulations (`enterprise_twin/`) and customer-VPC cutover tasks; zero unverified third-party certifications (SOC 2 / ISO 27001 / FedRAMP ATO) or unmeasured performance claims introduced.
- [ ] All commits include a Developer Certificate of Origin trailer (`git commit -s` / `Signed-off-by:`), and `make verify-all` passes locally.
