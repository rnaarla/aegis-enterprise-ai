# Changelog

All notable changes to **Aegis Enterprise AI** are documented in this file.
For the complete commit-by-commit chronological engineering ledger (`RN-001` through `RN-016`) with exact timestamps, diff statistics, rationale, and CI/Release provenance, see [`docs/RELEASE_NOTES.md`](docs/RELEASE_NOTES.md).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-01

### Added
- **Zero-Dollar Local Kubernetes GKE-Parity Harness (`make demo-k8s-gke-local`):** Automated `kind` / `minikube` GKE-parity overlay (`deploy/helm/aegis/values-kind-gke-local.yaml` + `scripts/run_local_k8s_gke_demo.py`) deploying all 8 rootless `UID 65532` `prod-runtime` pods with GKE Workload Identity annotations, `NetworkPolicy`, `PodDisruptionBudget`, PostgreSQL `FORCE ROW LEVEL SECURITY` (`NOBYPASSRLS`), and `Valkey 8.0` at `$0.00` cloud spend.
- **Zero-Dollar Cloud Buyer Sandboxes:** Added Hugging Face Docker Space zero-card deployment configuration (`deploy/spaces/README.md`) alongside Render Free Blueprint (`render.yaml`) and GitHub Codespaces (`.devcontainer/devcontainer.json`).

### Changed
- **GCP GKE First-Apply Hardening & Lockstep Version Gate (`REM-04` / `REM-05`):** Added Google Cloud API enablement, Cloud KMS service-agent CMEK IAM bindings, private CMEK Artifact Registry, Binary Authorization enclave policy, Cloud SQL users/Secret Manager secrets, and ephemeral diligence sandbox toggles (`sandbox_ephemeral_mode`, `enable_gpu_pool`, `enable_private_endpoint`) to `deploy/terraform/design_partner_gcp_gke/main.tf`; synchronized `0.3.1` across `pyproject.toml`, `Chart.yaml`, `zarf.yaml`, and SBOM metadata; replaced `redis:7.4-alpine` (`RSALv2`/`SSPLv1`) with OSI-permissive `valkey/valkey:8.0-alpine` (`BSD-3-Clause`) across all Compose and Zarf manifests.

## [0.3.0] - 2026-11-30

### Added
- **Guided PE Buyer & Operating-Partner Workbench (`/ui`):** 6-view interactive browser console (`services/runtime_host/demo_workbench.py`), 30/60/90-day pilot rollout planner (`enterprise_twin/demo_planner.py`), CISO/CFO/Ops stakeholder contradiction solver (`StakeholderDiscoverySession`), and transparent live-vs-simulated disclosure badges (`docs/DEMO_WALKTHROUGH.md`).
- **One-Click Local & Cloud Sandbox Deployment:** Zero-Docker `make demo` / `make demo-check` launcher (`scripts/start_demo.py`), full-stack `deploy/docker-compose.demo.yml`, GitHub Codespaces devcontainer (`.devcontainer/devcontainer.json`), Render Blueprint (`render.yaml`), and Railway manifest (`railway.json`).
- **Supply-Chain CycloneDX 1.5 SBOM, License Gate & Repository Governance:** Deterministic stdlib SBOM and license compliance generator (`scripts/generate_sbom_and_license_report.py`), committed `sbom/aegis-cyclonedx-1.5.sbom.json` and `sbom/license-compliance-report.json` across all 49 PyPI + npm locked dependencies, SHA-pinned tag release workflow (`.github/workflows/release.yml`), Dependabot v2 configuration (`.github/dependabot.yml`), `CODEOWNERS`, PR verification template, `SECURITY.md`, and `CONTRIBUTING.md`.
- **Break-Glass & Disaster Recovery Runbook:** Documented hardware-MFA 1-hour TTL elevation, PostgreSQL side-by-side PITR vs. expand/contract forward recovery, Redis cold-flush signing key rotation, and Terraform `.tflock` triage (`docs/RUNBOOK_BREAK_GLASS_AND_DR.md`).

### Changed
- **OOAD Cohesion & `12x11` Port Isolation Refactoring:** Enforced `<= 500` LOC ceiling across every production Python module, eliminated peer-to-peer service coupling via `aegis_core.ports` `Protocol` interfaces, enforced Law of Demeter in HTTP transport handlers, and added deterministic context-manager lifecycle cleanup (`tests/unit/test_architectural_boundaries.py`).

### Security
- **Production Infrastructure & Multi-Cloud Enclave Hardening (`INF-01..INF-20`):** Multi-stage rootless `UID 65532` `Dockerfile` (`prod-runtime` excluding `enterprise_twin` and `tests` vs. `demo-twin`), PostgreSQL `NOBYPASSRLS` runtime role separation (`deploy/docker/init-non-superuser.sql`), SSRF/redirect/private-CIDR egress guards, property-based & adversarial fuzzing (`tests/unit/test_dsa_and_fuzz.py`), Istio `STRICT` mTLS + SPIFFE `AuthorizationPolicy` manifests, and 40-character SHA-pinned GitHub Actions with `$0.00` public-runner cost guards (`tests/unit/test_infra_policy_gates.py`).

## [0.2.0] - 2026-11-28

### Added
- **Open-Core Edition Split (`enterprise/`):** Offline ES256 `aegis-entitlement+jwt` verifier (`packages/aegis_core/edition.py`) gating commercial V3 extensions (`aegis_enterprise.graph_rag` RLS-pruned multi-hop GraphRAG + calibrated relevance-floor abstention, and `aegis_enterprise.automated_runbooks` Day-2 SRE automation) while keeping all 12 core modules 100% Apache-2.0.
- **Stage A & Stage B 12-Module Multi-Replica Production Parity:**
  - *Identity & Delegation (`sso_delegation_broker`):* Remote OIDC JWKS verifier, W3C XML-DSig (`exc-c14n`) SAML 2.0 SP with XSW/replay protection, per-hop RFC 9449 DPoP & RFC 8705 mTLS verification, SCIM 2.0 `/Users` & `/Groups` CRUD with ReBAC revocation cascade, and cross-pod Redis 7 JTI revocation & nonce stores.
  - *Ingestion, ERP & PII (`legacy_ingestor`, `mcp_erp_bridge`, `pii_unmasking_proxy`):* z/OS `RECFM=VB` + `ODO`/`REDEFINES` COBOL parser, DB2 watermark CDC port, `Decimal('0.00')` reconciliation gate, Airflow/dbt pipelines, OpenAPI 3.x & Oracle REST MCP bridges, governed browser RPA fallback, multi-replica AES-GCM L2 Redis PII session vault, RFC 4122 deterministic UUID swapping, and contextual HIPAA PHI NER port.
  - *Runtime, FinOps, Eval & Control Plane:* `LiveTemporalClientBridge` + Slack/Teams HMAC webhooks, `vLLM` / NVIDIA Triton `TensorRT-LLM` / `llama.cpp` failover adapters, multi-replica WAL `AtomicBudgetGovernor` + `SilentFailureHealthMonitor` + `UsageBasedBillingMeter`, `ProductionLogDatasetCurator` + `CalibratedLLMJudge` (Cohen's `kappa` & Rogan-Gladen debiasing), AWS Design-Partner VPC Terraform (`deploy/terraform/design_partner_aws_vpc/`), and reproducible empirical single-host benchmarks (`benchmarks/`).

## [0.1.0] - 2026-11-25

### Added
- **Initial Hexagonal Kernel (`packages/aegis_core/`):** Frozen Pydantic domain models, `Protocol` ports, ES256 JWT/DPoP cryptographic primitives, bijective Feistel Luhn PAN / SSN FPE, `O(L + Z)` Aho-Corasick PII scanner, AIMD congestion controller, bounded `O(1)` ring-buffered OTel telemetry, and SHA-256 hash-chained `audit_ledger`.
- **PostgreSQL `FORCE RLS` & 12-Module Baseline Accelerator:** Kernel-enforced PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` with 8-hop cycle-safe recursive Zanzibar group CTE (`001_rls_schema.sql`), hybrid vector/lexical RRF retrieval, RFC 8693 token exchange (`<= 300s`), COBOL `CP037` `COMP-3` + ISO 20022 `pacs.008` ingestion, SOAP 1.2 WSDL-to-MCP bridge, M-of-N WebAuthn approval gate, conformal edge triage router, FOCUS 1.0 FinOps engine, 500-ticket shadow replay harness, OSCAL 1.1.2 / EU AI Act architecture scoper, TypeScript 6.0 Admin Portal SDK, Helm/Zarf/AWS/Azure Gov air-gap IaC, and 3-tier `pytest` suite.
