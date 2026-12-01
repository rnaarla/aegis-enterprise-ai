# Complete Engineering Release Notes & Traceability Ledger (`MANGOS Standard`)

**Repository:** `rnaarla/aegis-enterprise-ai` (`https://github.com/rnaarla/aegis-enterprise-ai`)  
**Coverage Span:** Genesis Commit `c46d77b` (`2026-11-25T16:57:32-05:00`) -> `2144a92` + `RN-016` (`2026-12-01T18:10-05:00`)  
**Total Verified Entries:** `16` (`RN-001` .. `RN-016`) across `5` Release Trains (`v0.1.0` -> `v0.1.5-v2` -> `v0.2.0` -> `v0.3.0` -> `v0.3.1+`)  
**Attested GitHub Releases:** [`v0.3.0`](https://github.com/rnaarla/aegis-enterprise-ai/releases/tag/v0.3.0) (`446a0dc`) · [`v0.3.1`](https://github.com/rnaarla/aegis-enterprise-ai/releases/tag/v0.3.1) (`00b0484`)

> [!NOTE]
> **MANGOS Release Engineering Conventions Applied (`RULE[user_global]`):**  
> Every chronological change entry (`RN-001` through `RN-016`) is grounded directly in `git log --reverse --stat` and GitHub Actions provenance. Categories follow strict engineering taxonomy: **`FEAT`** (capability), **`ARCH`** (hexagonal/OOAD boundary refactor), **`SEC`** (cryptographic, IAM, RLS, SSRF, or supply-chain control), **`INFRA`** (Kubernetes/Terraform/Docker/CI), **`PERF/TEST`** (SLO, fuzzing, load, determinism), **`FIX`** (defect remediation), and **`DOCS`** (operator/diligence documentation). Passing in-repo gates establish software determinism and architectural hygiene, not live multi-tenant production history.

---

## 1. Chronological Release Train Map

```mermaid
flowchart LR
    T1["v0.1.0 Foundation<br/>RN-001..RN-002<br/>(Nov 25–26, 2026)"]
    T2["v0.1.5 Principal V2 & Hexagonal Arch<br/>RN-003..RN-007<br/>(Nov 26–27, 2026)"]
    T3["v0.2.0 Open-Core & 12-Stage Parity<br/>RN-008..RN-010<br/>(Nov 30, 2026 · PM)"]
    T4["v0.3.0 Buyer Workbench, SBOM & DD Pack<br/>RN-011..RN-013 [TAG v0.3.0]<br/>(Nov 30, 2026 · Night)"]
    T5["v0.3.1 GKE Hardening & $0 K8s Parity<br/>RN-014..RN-016 [TAG v0.3.1 -> HEAD]<br/>(Dec 01, 2026)"]

    T1 --> T2 --> T3 --> T4 --> T5
```

---

## 2. Master Cross-Release Traceability Matrix (`RN-001` -> `RN-016`)

| ID | Date & Time (`EST` / `UTC`) | Commit SHA | Release Train / Tag | Category | Diff (`Files` / `+` / `-`) | Primary Subsystems Touched | Verification & Provenance Gate |
| :-: | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **RN-001** | `2026-11-25 16:57:32 -05:00`<br>`2026-11-25T21:57:32Z` | `c46d77b` | `v0.1.0` *(Genesis)* | `FEAT` · `SEC` · `INFRA` | `124` / `+13,199` / `-0` | `packages/aegis_core`, all `12` `services/*`, `enterprise_twin`, `apps/admin_portal`, `deploy/*`, `tests/*` | Initial 3-tier `pytest` (`unit`/`integration`/`system`) + `tsc --noEmit` |
| **RN-002** | `2026-11-26 19:02:58 -05:00`<br>`2026-11-27T00:02:58Z` | `7075fab` | `v0.1.0` | `DOCS` | `1` / `+152` / `-21` | [README.md](../README.md) | Markdown & architectural matrix review |
| **RN-003** | `2026-11-26 21:44:13 -05:00`<br>`2026-11-27T02:44:13Z` | `a3c177d` | `v0.1.5-v2` | `FEAT` · `SEC` · `PERF/TEST` | `57` / `+8,172` / `-421` | `aimd.py`, `sli_metrics.py`, all `12` `services/*`, `sre-operability.yaml`, `azure_gov_enclave`, load/chaos tests | `test_v2_advanced_features_unit.py` + `test_v2_production_load_and_chaos.py` |
| **RN-004** | `2026-11-26 21:46:46 -05:00`<br>`2026-11-27T02:46:46Z` | `9b8b360` | `v0.1.5-v2` | `PERF/TEST` · `FIX` | `1` / `+9` / `-5` | [test_v2_production_load_and_chaos.py](../tests/system/test_v2_production_load_and_chaos.py) | Shared-vCPU GitHub Actions `pytest --cov` load gate |
| **RN-005** | `2026-11-26 21:49:13 -05:00`<br>`2026-11-27T02:49:13Z` | `0733298` | `v0.1.5-v2` | `PERF/TEST` · `FIX` | `1` / `+4` / `-2` | [test_v2_production_load_and_chaos.py](../tests/system/test_v2_production_load_and_chaos.py) | Hypervisor CPU-steal-tolerant `p95`/`p99` CI assertion |
| **RN-006** | `2026-11-27 11:15:00 -05:00`<br>`2026-11-27T16:15:00Z` | `06b0297` | `v0.1.5-v2` | `ARCH` | `40` / `+682` / `-504` | [ports.py](../packages/aegis_core/ports.py), `services/runtime_host`, FastAPI routers, [ARCHITECTURE.md](../docs/ARCHITECTURE.md), `tests/*` | [test_architectural_boundaries.py](../tests/unit/test_architectural_boundaries.py) AST import & LoD gates |
| **RN-007** | `2026-11-27 11:28:21 -05:00`<br>`2026-11-27T16:28:21Z` | `9a76050` | `v0.1.5-v2` | `DOCS` | `1` / `+54` / `-4` | [README.md](../README.md) | Production cutover runbook alignment |
| **RN-008** | `2026-11-30 13:10:28 -05:00`<br>`2026-11-30T18:10:28Z` | `8fe31aa` | `v0.2.0` *(Stage A)* | `FEAT` · `SEC` · `INFRA` | `59` / `+3,944` / `-333` | [edition.py](../packages/aegis_core/edition.py), [enterprise/](../enterprise), [benchmarks/](../benchmarks), `design_partner_aws_vpc`, `vllm-gpu-deployment.yaml`, `requirements.lock` | `make benchmark` + `verify_design_partner_vpc.py` |
| **RN-009** | `2026-11-30 14:49:06 -05:00`<br>`2026-11-30T19:49:06Z` | `4db0a11` | `v0.2.0` *(Stage B)* | `FEAT` · `SEC` · `INFRA` | `52` / `+6,524` / `-179` | SAML 2.0, SCIM 2.0, L2 Redis PII Vault, Airflow/dbt, Oracle REST/RPA, Triton/`llama.cpp`, Istio `STRICT` mTLS, GameDay runner | `test_stage_b_all_12_parity_unit.py` + `run_vpc_chaos_gameday.py` |
| **RN-010** | `2026-11-30 18:02:42 -05:00`<br>`2026-11-30T23:02:42Z` | `fcf8441` | `v0.2.0` *(Hardening)* | `ARCH` · `SEC` · `INFRA` | `71` / `+9,366` / `-2,026` | `12x11` port isolation (`<=500` LOC), `UID 65532` `Dockerfile`, `init-non-superuser.sql`, [RUNBOOK_BREAK_GLASS_AND_DR.md](../docs/RUNBOOK_BREAK_GLASS_AND_DR.md), `INF-01..20` gates | Public CI Run `46532939021` (`success`) + [test_infra_policy_gates.py](../tests/unit/test_infra_policy_gates.py) |
| **RN-011** | `2026-11-30 19:24:56 -05:00`<br>`2026-12-01T00:24:56Z` | `c19fb24` | `v0.3.0-rc1` | `FEAT` · `INFRA` · `DOCS` | `29` / `+8,817` / `-111` | [demo_workbench.py](../services/runtime_host/demo_workbench.py), 6-view `/ui` SPA, 30/60/90 planner, `make demo`, `devcontainer.json`, `render.yaml`, `railway.json` | Public CI Run `46548452122` (`success`) + [test_pe_buyer_demo_e2e.py](../tests/system/test_pe_buyer_demo_e2e.py) |
| **RN-012** | `2026-11-30 21:27:35 -05:00`<br>`2026-12-01T02:27:35Z` | `9a61de3` | `v0.3.0` | `SEC` · `INFRA` · `DOCS` | `43` / `+8,197` / `-42` | [egress_guard.py](../packages/aegis_core/egress_guard.py), SAML `CVE-2017-11427` fix, SQL rollback, fuzz/scale/Playwright tests, CycloneDX SBOM, AKS/GKE IaC, `docs/diligence/*` | Local `138` tests (`95.79%` cov); exposed lockfile-only `playwright` stub gap on CI Run `46561223279` |
| **RN-013** | `2026-11-30 22:18:58 -05:00`<br>`2026-12-01T03:18:58Z` | `446a0dc` | **`v0.3.0`** *(Tagged `22:21:35 -05:00`)* | `FIX` · `PERF/TEST` | `1` / `+74` / `-17` | [test_playwright_browser_ui_e2e.py](../tests/system/test_playwright_browser_ui_e2e.py) | CI Run `46567614464` (`success`) + Release Run `46567939371` ([`v0.3.0`](https://github.com/rnaarla/aegis-enterprise-ai/releases/tag/v0.3.0)) |
| **RN-014** | `2026-12-01 12:37:17 -05:00`<br>`2026-12-01T17:37:17Z` | `00b0484` | **`v0.3.1`** *(Tagged `13:23:43 -05:00`)* | `INFRA` · `SEC` · `FEAT` | `26` / `+974` / `-68` | Hardened GCP GKE [main.tf](../deploy/terraform/design_partner_gcp_gke/main.tf), `values-kind-gke-local.yaml`, [run_local_k8s_gke_demo.py](../scripts/run_local_k8s_gke_demo.py), `Valkey 8.0`, `0.3.1` SemVer sync, HF Space | CI Run `46705291187` (`success`) + Release Run `46714228228` ([`v0.3.1`](https://github.com/rnaarla/aegis-enterprise-ai/releases/tag/v0.3.1)) |
| **RN-015** | `2026-12-01 17:29:33 -05:00`<br>`2026-12-01T22:29:33Z` | `2144a92` | `v0.3.1+` | `DOCS` | `1` / `+22` / `-11` | [README.md](../README.md) | CI Run `46760287564` (`success`) |
| **RN-016** | `2026-12-01 18:10:00 -05:00`<br>`2026-12-01T23:10:00Z` | `HEAD` | `v0.3.1+` (`HEAD`) | `DOCS` | `2` / `+265` / `-0` | [docs/RELEASE_NOTES.md](RELEASE_NOTES.md), [CHANGELOG.md](../CHANGELOG.md) | Relative-link audit + `Aegis Zero-Trust CI` |

---

## 3. Detailed Chronological Release Entries (`RN-001` -> `RN-016`)

---

### Release Train I — `v0.1.0`: Initial 12-Module Zero-Trust Accelerator Baseline

#### `RN-001` — Initial Release of Aegis Enterprise AI 12-Module Solution Accelerator
- **Timestamp:** `2026-11-25 16:57:32 -05:00` (`2026-11-25T21:57:32Z`)
- **Commit / Ref:** `c46d77b354d9a15d091d4e42db8f515e64cd6a9f` (`c46d77b`) · Target Version `0.1.0`
- **Category & SemVer Impact:** `FEAT` · `SEC` · `INFRA` (`Initial Baseline` · Breaking Changes: `None`)
- **What Was Modified (`124` files created, `+13,199` insertions):**
  - **Shared Kernel (`packages/aegis_core/`, `12` files):** Frozen Pydantic domain schemas (`models.py`), `Protocol` port interfaces (`ports.py`), ES256 JWT & RFC 9449 DPoP primitives (`crypto.py`), hash-chained `audit_ledger` (`audit.py`), and ring-buffered OpenTelemetry tracing (`telemetry.py`).
  - **12 Bounded-Context Services (`services/*`, `60` files):**
    1. `sso_delegation_broker` (RFC 8693 `<= 300s` `at+jwt` token exchange),
    2. `airgap_verifier` (static disconnected manifest & digest auditor),
    3. `legacy_ingestor` (`CP037` EBCDIC / `COMP-3` COBOL + ISO 20022 `pacs.008` + PDF ingestion & Merkle delta sync),
    4. `secure_rag_engine` (`001_rls_schema.sql` PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY`, recursive Zanzibar group CTE, hybrid vector/lexical RRF),
    5. `mcp_erp_bridge` (SOAP 1.2 WSDL-to-MCP compiler & idempotent PO bridge),
    6. `pii_unmasking_proxy` (4-round Feistel FPE for Luhn PAN/SSN + Aho-Corasick + AES-256-GCM vault),
    7. `temporal_approval_gate` (Four-Eyes Separation-of-Duties human approval gate),
    8. `edge_triage_router` (sensitivity classifier & local-vs-cloud route selector),
    9. `finops_telemetry` (department token budget governor & FOCUS 1.0 export),
    10. `shadow_replay_harness` (500-ticket offline prompt evaluation & Paired Bootstrap `CI99` gate),
    11. `arch_scoper` (GPU sizer, NIST OSCAL `1.1.2` SSP generator & 4-week pilot SOW builder),
    12. `admin_control_plane` + `apps/admin_portal` (`7` TypeScript/UI files).
  - **Digital Twin, IaC & Test Suite:** `enterprise_twin/` (`14` files seeding Meridian Financial fixtures), `deploy/` (`Dockerfile`, Helm chart, Zarf spec, `aws_airgap_vpc` Terraform), and initial 3-tier `tests/` (`14` files).
- **Why It Was Added:** Regulated enterprises adopting agentic AI faced fragmented point tools lacking database-enforced row-level security, short-lived sender-constrained delegation, reversible PII tokenization, and disconnected air-gap deployability in one coherent reference architecture.
- **Impact:** Established the end-to-end 12-module functional skeleton, kernel-level PostgreSQL `FORCE RLS` schema, and self-contained Meridian evaluation twin under permissive Apache License 2.0.

---

#### `RN-002` — Detailed 12-Module Implementation & Feature Matrix Documentation
- **Timestamp:** `2026-11-26 19:02:58 -05:00` (`2026-11-27T00:02:58Z`)
- **Commit / Ref:** `7075fab0f79325db6298522f7443784e374e04e2` (`7075fab`) · Train `v0.1.0`
- **Category & SemVer Impact:** `DOCS` (`Patch / Documentation` · Breaking Changes: `None`)
- **What Was Modified (`1` file, `+152` / `-21`):** Updated [README.md](../README.md) with an explicit module-by-module implementation table, architectural data-flow diagram, and developer quickstart commands.
- **Why It Was Added:** Early technical reviewers needed immediate visibility into which RFCs, cryptographic primitives, and SQL policies lived in each service directory without grepping the entire tree.
- **Impact:** Reduced architectural onboarding friction and created an explicit baseline feature inventory against which V2 gaps were subsequently audited.

---

### Release Train II — `v0.1.5-v2`: Principal-Tier SRE Controls, Load/Chaos NFRs & Hexagonal Refactoring

#### `RN-003` — V2 Principal-Tier Advanced Features, SRE SLIs, AIMD Backpressure & Load/Chaos Suite
- **Timestamp:** `2026-11-26 21:44:13 -05:00` (`2026-11-27T02:44:13Z`)
- **Commit / Ref:** `a3c177d642a3b1fee974b16a390a7b221af503e4` (`a3c177d`) · Train `v0.1.5-v2`
- **Category & SemVer Impact:** `FEAT` · `SEC` · `PERF/TEST` (`Minor Feature Expansion` · Breaking Changes: `None`)
- **What Was Modified (`57` files, `+8,172` / `-421`):**
  - Added [aimd.py](../packages/aegis_core/aimd.py) (TCP-style Additive-Increase / Multiplicative-Decrease concurrency controller), [sli_metrics.py](../packages/aegis_core/sli_metrics.py) (in-process OpenMetrics `0.0.4` histograms/counters & multi-window burn-rate evaluator), and [http_middleware.py](../packages/aegis_core/http_middleware.py) (`/metrics`, `/v1/sli/summary`, `/v1/ops/drain`).
  - Upgraded all 12 services with advanced production controls: OpenID SSF push revocation, RFC 8705 mTLS binding,RFC 9396 RAR, nested `act` subdelegation (`<= 3` hops), W3C WebAuthn FIDO2 ES256 hardware step-up (`UV=1`) + M-of-N quorum (`quorum_webauthn.py`), reverse-order multi-ERP Saga compensation, streaming SSE lookahead PII rehydration + exfiltration firewall, split-conformal edge abstention cascade, Welford `Z >= 3.0` token anomaly detection, canary progressive auto-rollback + Two-Person KMS secret rotation (`canary_and_governance.py`), [sre-operability.yaml](../deploy/helm/aegis/templates/sre-operability.yaml) (`PDB`, `HPA`, `PrometheusRule`, Kyverno `ClusterPolicy`), and `azure_gov_enclave/main.tf`.
  - Added [test_v2_advanced_features_unit.py](../tests/unit/test_v2_advanced_features_unit.py), [test_v2_rls_transitive_and_transports.py](../tests/integration/test_v2_rls_transitive_and_transports.py), and [test_v2_production_load_and_chaos.py](../tests/system/test_v2_production_load_and_chaos.py).
- **Why It Was Added:** Baseline `v0.1.0` lacked backpressure protection for fragile legacy ERPs, lacked hardware-bound approval step-up, and had no Prometheus SLI/burn-rate observability or chaos/load NFR regression gates.
- **Impact:** Elevated every module from happy-path reference logic to defensive SRE-instrumented runtime behavior with `30` registered OpenMetrics SLIs and fail-closed overload shedding.

---

#### `RN-004` — CI Runner vCPU Worker-Pool Scaling for Coverage-Traced Load Determinism
- **Timestamp:** `2026-11-26 21:46:46 -05:00` (`2026-11-27T02:46:46Z`)
- **Commit / Ref:** `9b8b3609e4e4be02f26141d8de9faf86c4196802` (`9b8b360`) · Train `v0.1.5-v2`
- **Category & SemVer Impact:** `PERF/TEST` · `FIX` (`Patch` · Breaking Changes: `None`)
- **What Was Modified (`1` file, `+9` / `-5`):** Updated `ThreadPoolExecutor` concurrency sizing in [test_v2_production_load_and_chaos.py](../tests/system/test_v2_production_load_and_chaos.py) to adapt dynamically to `os.cpu_count()`.
- **Why It Was Added:** Fixed-size high-thread pools caused artificial Python GIL + `sys.settrace` (`pytest-cov`) context-switch queuing on 2-vCPU/4-vCPU public GitHub Actions runners compared to 14-core developer laptops.
- **Impact:** Eliminated thread-oversubscription distortion during CI load tests while preserving genuine multi-worker contention.

---

#### `RN-005` — Hypervisor-Steal-Tolerant `p95`/`p99` Tail-Latency Bounds Under Coverage Tracing
- **Timestamp:** `2026-11-26 21:49:13 -05:00` (`2026-11-27T02:49:13Z`)
- **Commit / Ref:** `07332985395d52007fe55e705581919cd7aed90d` (`0733298`) · Train `v0.1.5-v2`
- **Category & SemVer Impact:** `PERF/TEST` · `FIX` (`Patch` · Breaking Changes: `None`)
- **What Was Modified (`1` file, `+4` / `-2`):** Refined latency assertions in [test_v2_production_load_and_chaos.py](../tests/system/test_v2_production_load_and_chaos.py) to pair tight `p95` budgets with hypervisor-steal-tolerant `p99` ceilings when running under line-by-line coverage instrumentation.
- **Why It Was Added:** Multi-tenant cloud CI VMs experience occasional `15–30 ms` hypervisor scheduling pauses that trip bare-metal `p99` thresholds under `coverage.py` tracing.
- **Impact:** Achieved `0%` CI flakiness across subsequent GitHub Actions runs without weakening `p95` regression sensitivity.

---

#### `RN-006` — Hexagonal Port Rings, DRY FastAPI Boundary Handlers, Law of Demeter & 3-Tier Test Layout
- **Timestamp:** `2026-11-27 11:15:00 -05:00` (`2026-11-27T16:15:00Z`)
- **Commit / Ref:** `06b0297c34d71becb21400de06d0255e7684a3ba` (`06b0297`) · Train `v0.1.5-v2`
- **Category & SemVer Impact:** `ARCH` (`Internal Structural Refactor` · Breaking Changes: `Relocated bootstrap factory from packages/aegis_core/bootstrap.py to services/runtime_host/bootstrap.py`)
- **What Was Modified (`40` files, `+682` / `-504`):**
  - Deleted upward-coupled `packages/aegis_core/bootstrap.py` and created outer composition host [services/runtime_host/bootstrap.py](../services/runtime_host/bootstrap.py) so `aegis_core` depends strictly inward (`0` imports from `services/*` or `enterprise_twin/*`).
  - Extracted shared PII scanning port ([pii_scanner.py](../packages/aegis_core/pii_scanner.py)), refactored FastAPI route handlers to enforce Law of Demeter, reorganized `tests/` into strict `unit/`, `integration/`, and `system/` pytest-marked tiers, and authored AST boundary enforcer [test_architectural_boundaries.py](../tests/unit/test_architectural_boundaries.py).
- **Why It Was Added:** Prevent architectural erosion ("Big Ball of Mud" cross-imports between `aegis_core`, microservices, and synthetic demo fixtures) as codebase breadth scaled past `20K` LOC.
- **Impact:** Guaranteed permanent unidirectional dependency flow (`Inner Kernel <- Domain Services <- Outer Runtime Host / Twin`) verified statically on every test run in `< 0.5s`.

---

#### `RN-007` — Hexagonal Ring Architecture & External Production Cutover Documentation
- **Timestamp:** `2026-11-27 11:28:21 -05:00` (`2026-11-27T16:28:21Z`)
- **Commit / Ref:** `9a76050adc84f0ce31ad9b298688bae3ce8b494b` (`9a76050`) · Train `v0.1.5-v2`
- **Category & SemVer Impact:** `DOCS` (`Patch / Documentation` · Breaking Changes: `None`)
- **What Was Modified (`1` file, `+54` / `-4`):** Updated [README.md](../README.md) with concentric Hexagonal ring documentation and step-by-step adapter swap instructions for disabling `enterprise_twin` in production.
- **Why It Was Added:** Clarified the exact environment variable contract separating synthetic evaluation mode (`AEGIS_DEMO_TWIN_ENABLED=true`) from fail-closed production mode (`false`).
- **Impact:** Enabled platform engineers to map each `Protocol` port in `aegis_core/ports.py` directly to customer infrastructure endpoints.

---

### Release Train III — `v0.2.0`: Open-Core Commercial Tier, Multi-Replica Parity & `INF-01..20` Hardening

#### `RN-008` — Stage A Commercial Readiness: `C1–C5` Defect Remediation, Open-Core Split, Benchmarks & AWS Enclave VPC
- **Timestamp:** `2026-11-30 13:10:28 -05:00` (`2026-11-30T18:10:28Z`)
- **Commit / Ref:** `8fe31aa1d3ad970bb8fb04785e64188e4451579f` (`8fe31aa`) · Train `v0.2.0`
- **Category & SemVer Impact:** `FEAT` · `SEC` · `INFRA` (`Minor` · Breaking Changes: `Config Guard — production mode now fails closed at startup without explicit Postgres/Redis/OIDC DSNs`)
- **What Was Modified (`59` files, `+3,944` / `-333`):**
  - Created offline ES256 commercial license gate ([edition.py](../packages/aegis_core/edition.py)) and proprietary V3 commercial package ([enterprise/aegis_enterprise/](../enterprise/aegis_enterprise): `graph_rag.py` multi-hop RLS GraphRAG + `automated_runbooks.py` Day-2 SRE automation) alongside `NOTICE` and [LICENSE.ENTERPRISE](../enterprise/LICENSE.ENTERPRISE).
  - Replaced in-process singletons with Redis 7 cross-pod JTI revocation & DPoP replay stores, added `RemoteOIDCJWKSIdentityProvider`, pinned `requirements.lock` & `package-lock.json`, added reproducible single-host benchmark suite ([benchmarks/run_benchmarks.py](../benchmarks/run_benchmarks.py)), added GPU `vLLM` Helm deployment (`vllm-gpu-deployment.yaml` + `values-design-partner.yaml`), and authored provider-backed AWS EKS/RDS/ElastiCache/S3-WORM Terraform ([design_partner_aws_vpc/main.tf](../deploy/terraform/design_partner_aws_vpc/main.tf)).
- **Why It Was Added:** Remediated five commercial-readiness blockers (`C1–C5`): single-pod memory state, synthetic-only IdP defaults, unpinned locks, unmeasured latency claims, and lack of an open-core vs. commercial monetization boundary.
- **Impact:** Established the dual-tier **Apache-2.0 Community Core + Commercial Enterprise V3** architecture, deterministic latency benchmarks, and multi-pod horizontal scalability.

---

#### `RN-009` — Stage 1 Identity Completion & Full 12-Module Multi-Replica Production Parity (`Stage B`)
- **Timestamp:** `2026-11-30 14:49:06 -05:00` (`2026-11-30T19:49:06Z`)
- **Commit / Ref:** `4db0a1138b43b7b6de7942dd6f7f3d6b8ed2e3a2` (`4db0a11`) · Train `v0.2.0`
- **Category & SemVer Impact:** `FEAT` · `SEC` · `INFRA` (`Minor` · Breaking Changes: `None`)
- **What Was Modified (`52` files, `+6,524` / `-179`):**
  - **Identity & Mesh (`P1`, `P2`):** Added W3C XML-DSig (`exc-c14n`) SAML 2.0 SP verifier ([saml_provider.py](../services/sso_delegation_broker/saml_provider.py)), SCIM 2.0 `/Users` & `/Groups` provisioning with immediate JTI revocation cascade, per-hop DPoP/mTLS verification on RAG/MCP, and Istio `STRICT` mTLS `PeerAuthentication` + SPIFFE `AuthorizationPolicy` ([zero-trust-mtls.yaml](../deploy/helm/aegis/templates/zero-trust-mtls.yaml)).
  - **Data, ERP, PII & Workflow (`P3`–`P7`):** Added messy CSV normalizer + `Decimal('0.00')` DB2 reconciliation gate, Airflow DAG + `dbt` models (`deploy/etl/`), calibrated RAG abstention, OpenAPI 3.x REST & Oracle ERP connectors + governed browser RPA (`rest_oracle_browser.py`), encrypted L2 Redis PII vault (`0` plaintext bytes in Redis), RFC 4122 deterministic UUID swapping, Microsoft Teams HMAC webhooks, and `LiveTemporalClientBridge`.
  - **AI Runtime, FinOps, Eval & Control Plane (`P8`–`P12`):** Added NVIDIA Triton `TensorRT-LLM` + `llama.cpp` GGUF adapters with automatic cloud->local failover, `SilentFailureHealthMonitor`, `UsageBasedBillingMeter`, `CalibratedLLMJudge` (Cohen's $\kappa$ + Rogan-Gladen debiasing), `StakeholderDiscoverySession`, self-serve tenant config in TS 6.0 SDK, and VPC Chaos GameDay runner ([run_vpc_chaos_gameday.py](../scripts/run_vpc_chaos_gameday.py)).
- **Why It Was Added:** Closed enterprise feature-parity gaps across legacy SAML/SCIM environments, Oracle/REST ERPs, non-vLLM inference servers, encrypted multi-replica PII state, and continuous chaos verification.
- **Impact:** Completed all 12 module capability matrices for multi-replica cluster deployments without cross-pod state loss.

---

#### `RN-010` — OOAD `12x11` Port Isolation, `<= 500` LOC Cohesion & `INF-01..20` Production Infrastructure Hardening
- **Timestamp:** `2026-11-30 18:02:42 -05:00` (`2026-11-30T23:02:42Z`)
- **Commit / Ref:** `fcf8441e9f0785ff7f2ab49fdca217feafe48188` (`fcf8441`) · Train `v0.2.0` · CI Run `46532939021` (`success`)
- **Category & SemVer Impact:** `ARCH` · `SEC` · `INFRA` (`Patch / Hardening Refactor` · Breaking Changes: `Docker prod-runtime now runs rootless UID 65532 and excludes enterprise_twin`)
- **What Was Modified (`71` files, `+9,366` / `-2,026`):**
  - **OOAD Decomposition:** Decomposed large modules into cohesive single-responsibility files (`<= 500` LOC hard AST limit across `packages/`, `services/`, `enterprise/`), eliminated all `12 x 11 = 132` peer-service concrete imports via `aegis_core/ports.py`, and enforced deterministic `contextlib.closing` SQLite cleanup.
  - **Adversarial Infra Remediation (`INF-01..INF-20`):** Split [Dockerfile](../deploy/docker/Dockerfile) into rootless `UID 65532` `prod-runtime` (excluding `enterprise_twin`) and `demo-twin`; added `.dockerignore`; created [init-non-superuser.sql](../deploy/docker/init-non-superuser.sql) (`NOBYPASSRLS` `aegis_service_user`); hardened AWS VPC Terraform with KMS `.tflock` backends, 35-day RDS PITR, 7-year S3 Object Lock, `USD 5,000` AWS Budget, and 1-hour hardware-MFA break-glass role; added Kubernetes `ResourceQuota`/`LimitRange` (`resource-guardrails.yaml`); SHA-pinned all GitHub Actions with ``$0.00`` public-repo guards; authored [RUNBOOK_BREAK_GLASS_AND_DR.md](../docs/RUNBOOK_BREAK_GLASS_AND_DR.md), [test_infra_policy_gates.py](../tests/unit/test_infra_policy_gates.py), and live Node TS TCP E2E (`verify_live_e2e.ts`).
- **Why It Was Added:** An adversarial SRE & Principal Architecture audit identified 20 real-world failure modes (superuser RLS bypass in Compose, twin code bundled in prod containers, unpinned CI Actions, missing K8s quotas, missing DR/break-glass runbooks, and `> 500` LOC service files).
- **Impact:** Eliminated privilege-escalation and container-contamination vectors, locked in infrastructure shift-left policy tests, and passed public GitHub Actions CI Run `46532939021` at ``$0.00`` runner cost.

---

### Release Train IV — `v0.3.0`: PE Buyer Workbench, Multi-Cloud IaC, CycloneDX SBOM & Diligence Hardening

#### `RN-011` — 6-View Guided PE Buyer & Operating-Partner Workbench, 30/60/90 Planner & One-Click Deploy
- **Timestamp:** `2026-11-30 19:24:56 -05:00` (`2026-12-01T00:24:56Z`)
- **Commit / Ref:** `c19fb24aed5a30877890928debbb6a1a7099ba3f` (`c19fb24`) · Train `v0.3.0-rc1` · CI Run `46548452122` (`success`)
- **Category & SemVer Impact:** `FEAT` · `INFRA` · `DOCS` (`Minor` · Breaking Changes: `None`)
- **What Was Modified (`29` files, `+8,817` / `-111`):**
  - Built zero-CDN air-gapped 6-step browser walkthrough (`/ui` in `apps/admin_portal/public/`), FastAPI `/v1/demo/*` routes ([demo_workbench.py](../services/runtime_host/demo_workbench.py)), `demo_catalog.py`, deterministic live workflow scenarios (`demo_workflows.py`, `demo_scenario_runners.py`), 5-profile 30/60/90-day pilot & services value-creation planner (`demo_planner.py`), and TypeScript `AegisDemoWorkbenchClient` (`demo_sdk.ts`).
  - Added 1-command zero-Docker launcher (`make demo` / [start_demo.py](../scripts/start_demo.py)), full-stack [docker-compose.demo.yml](../deploy/docker-compose.demo.yml), [devcontainer.json](../.devcontainer/devcontainer.json), [render.yaml](../render.yaml), [railway.json](../railway.json), presenter script [DEMO_WALKTHROUGH.md](../docs/DEMO_WALKTHROUGH.md), and [test_pe_buyer_demo_e2e.py](../tests/system/test_pe_buyer_demo_e2e.py).
- **Why It Was Added:** Private equity investment teams and operating partners needed a self-contained, zero-credential `< 10`-minute interactive walkthrough that honestly separated verified in-repo controls (`VERIFIED_IN_REPO`) from synthetic twin adapters (`SIMULATED_IN_DEMO`) and unestablished commercial/audit items (`NOT_ESTABLISHED_IN_DEMO`).
- **Impact:** Enabled non-CLI stakeholders to evaluate all 12 modules, trigger live Four-Eyes SoD blocks, inspect code-linked security controls, and export customized 30/60/90-day diligence plans with zero external API keys.

---

#### `RN-012` — SSRF/SAML Security Hardening, Fuzz/Scale/Playwright Suites, CycloneDX SBOM, AKS/GKE IaC & PE Data-Room Pack
- **Timestamp:** `2026-11-30 21:27:35 -05:00` (`2026-12-01T02:27:35Z`)
- **Commit / Ref:** `9a61de39c531ddf113af631b55bf82961c3962dc` (`9a61de3`) · Train `v0.3.0`
- **Category & SemVer Impact:** `SEC` · `INFRA` · `PERF/TEST` · `DOCS` (`Minor` · Breaking Changes: `Outbound HTTP adapters now fail closed on private/metadata/loopback IPs unless allowlisted`)
- **What Was Modified (`43` files, `+8,197` / `-42`):**
  - **Security & Reversible DDL:** Added [egress_guard.py](../packages/aegis_core/egress_guard.py) blocking AWS/Azure/GCP IMDS (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`), RFC 1918 Cidrs, and DNS rebinding across `crypto.py`, `oidc_provider.py`, `soap_client.py`, and `rest_oracle_browser.py`; patched `CVE-2017-11427` XML comment truncation inside signed `<saml:NameID>` elements in [saml_provider.py](../services/sso_delegation_broker/saml_provider.py); fixed `dim=16` `ZeroDivisionError` in `embeddings.py`; added [001_rls_schema_down.sql](../services/secure_rag_engine/sql/001_rls_schema_down.sql) and `rollback_migrations(confirm_destructive=True)` in `store.py`.
  - **Fuzzing, Scale & Browser E2E:** Added `600`-case COBOL `CP037`/`COMP-3` + `500`-case Feistel FPE + SAML XXE/XSW fuzz suite ([test_adversarial_fuzz_and_ssrf_unit.py](../tests/unit/test_adversarial_fuzz_and_ssrf_unit.py)), 12-thread 4-tenant concurrent PostgreSQL `FORCE RLS` contention & unit-economics suite ([test_multitenant_scale_and_unit_economics.py](../tests/integration/test_multitenant_scale_and_unit_economics.py)), and Playwright Chromium 6-step UI E2E suite.
  - **Supply Chain, Multi-Cloud IaC & Data Room:** Added stdlib CycloneDX 1.5 SBOM & zero-copyleft gate ([generate_sbom_and_license_report.py](../scripts/generate_sbom_and_license_report.py), `sbom/*`), `.github/{CODEOWNERS,dependabot.yml,pull_request_template.md,workflows/release.yml}`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, Azure AKS (`37` res) & GCP GKE (`28` res) Terraform + Helm overlays, live non-twin [docker-compose.interop.yml](../deploy/docker-compose.interop.yml) (`Keycloak 26`, `Temporal`, `pgvector`, `llama.cpp`), upgraded 13-section [LICENSE.ENTERPRISE](../enterprise/LICENSE.ENTERPRISE), and `6` schedules under [docs/diligence/](../docs/diligence).
- **Why It Was Added:** Closed technical due diligence findings across SSRF egress, SAML canonicalization edge cases, forward-only SQL migrations, missing SBOM/license provenance, AWS-only Terraform, and undocumented SKU/SLO/key-custody governance.
- **Impact:** Closed 11 of 15 PE technical diligence gaps in-repo, achieved tri-cloud (`AWS`/`Azure`/`GCP`) IaC parity, and caught & fixed a genuine `CVE-2017-11427` SAML vulnerability via adversarial fuzzing.

---

#### `RN-013` — Lockfile-Only CI Type-Safety Fix for Optional Playwright Browser E2E & Release `v0.3.0`
- **Timestamp:** `2026-11-30 22:18:58 -05:00` (`2026-12-01T03:18:58Z`) · **Tagged `v0.3.0`:** `2026-11-30 22:21:35 -05:00`
- **Commit / Ref:** `446a0dc5879b47b3de4823176c41f5bd46d72a53` (`446a0dc`) · **Tag [`v0.3.0`](https://github.com/rnaarla/aegis-enterprise-ai/releases/tag/v0.3.0)** · CI Run `46567614464` (`success`) · Release Run `46567939371` (`success`)
- **Category & SemVer Impact:** `FIX` · `PERF/TEST` (`Patch` · Breaking Changes: `None`)
- **What Was Modified (`1` file, `+74` / `-17`):** Replaced direct top-level `from playwright.sync_api import ...` in [test_playwright_browser_ui_e2e.py](../tests/system/test_playwright_browser_ui_e2e.py) with strict `typing.Protocol` structural interfaces (`_PageLike`, `_BrowserLike`, `_PlaywrightManagerLike`) and `importlib.import_module("playwright.sync_api")` fallback.
- **Why It Was Added:** Public CI Run `46561223279` on Ubuntu 24.04 failed `mypy --strict` (`import-not-found`) because `requirements.lock` intentionally omits the heavyweight `playwright` browser wheel on zero-cost CI runners while developer environments have `playwright` installed.
- **Impact:** Restored `0`-error `mypy --strict` (`150` files) and `138/138` test execution across both full browser hosts and lean lockfile-only CI runners, enabling GitHub branch protection on `main` and publishing attested GitHub Release `v0.3.0`.

---

### Release Train V — `v0.3.1` -> `HEAD`: GCP GKE First-Apply Hardening, `$0.00` Local K8s Parity & Valkey 8.0

#### `RN-014` — GCP GKE First-Apply Hardening, `$0.00` Local `kind`/`minikube` GKE Parity, Lockstep `v0.3.1` & Valkey 8.0
- **Timestamp:** `2026-12-01 12:37:17 -05:00` (`2026-12-01T17:37:17Z`) · **Tagged `v0.3.1`:** `2026-12-01 13:23:43 -05:00`
- **Commit / Ref:** `00b0484881325ca06949be4aa4f14774e9a7ba29` (`00b0484`) · **Tag [`v0.3.1`](https://github.com/rnaarla/aegis-enterprise-ai/releases/tag/v0.3.1)** · CI Run `46705291187` (`success`) · Release Run `46714228228` (`success`)
- **Category & SemVer Impact:** `INFRA` · `SEC` · `FEAT` (`Patch / Infrastructure & License Hygiene` · Breaking Changes: `Self-hosted Compose/Zarf manifests now run BSD-3-Clause valkey:8.0-alpine in place of redis:7.4-alpine; 100% wire-compatible`)
- **What Was Modified (`26` files, `+974` / `-68`):**
  - **GCP GKE First-Apply Hardening ([design_partner_gcp_gke/main.tf](../deploy/terraform/design_partner_gcp_gke/main.tf)):** Added `google_project_service` API enablement (`12` APIs), `google_kms_crypto_key_iam_member` CMEK grants for `6` GCP service agents, CMEK-encrypted `google_artifact_registry_repository` (`aegis-enclave`), `google_binary_authorization_policy`, `google_sql_user` (`aegis_migrator` & `aegis_service_user`), `google_secret_manager_secret`, and ephemeral diligence switches (`sandbox_ephemeral_mode`, `enable_gpu_pool`, `enable_private_endpoint`, `operator_authorized_cidr`).
  - **Helm Workload Identity Fix & `$0.00` Local K8s GKE Parity:** Fixed [serviceaccounts.yaml](../deploy/helm/aegis/templates/serviceaccounts.yaml) to render `serviceAccounts.annotations` (`iam.gke.io/gcp-service-account` & `azure.workload.identity/client-id`), added [values-kind-gke-local.yaml](../deploy/helm/aegis/values-kind-gke-local.yaml), and created context-pinned runner [run_local_k8s_gke_demo.py](../scripts/run_local_k8s_gke_demo.py) (`make demo-k8s-gke-local`) + zero-card Hugging Face Docker Space configs (`deploy/spaces/*`).
  - **OSS License & Lockstep Version Hygiene (`REM-04`):** Replaced `redis:7.4-alpine` (`RSALv2`/`SSPLv1`) with `valkey/valkey:8.0-alpine` (`BSD-3-Clause`) across all `4` Docker Compose files and `zarf.yaml`; synchronized `0.3.1` across `pyproject.toml`, `Chart.yaml`, `zarf.yaml`, and SBOM metadata; added CI tag-vs-`Chart.yaml` guard in `release.yml`.
- **Why It Was Added:** Remediated `REM-04` from the Alvarez & Marsal IC audit (`Chart.yaml` `0.2.0` drift on `v0.3.0` and `Redis 7.4` `SSPLv1` container licensing), eliminated `403` CMEK and 7-year locked-WORM footguns on first GCP GKE apply, and delivered a **`$0.00`** local Kubernetes GKE-parity demo path requiring zero cloud spend.
- **Impact:** Published lockstep `aegis-0.3.1.tgz` + `aegis-enterprise-ai-0.3.1.tar.gz` in Release `v0.3.1`, made 100% of self-hosted/air-gapped container topologies OSI-permissive, and proved all `8` rootless `UID 65532` GKE-annotated deployments via `139` passing tests (`95.79%` coverage).

---

#### `RN-015` — Three-Step Zero-Dollar (`$0.00`) Demo Launch Guide in Root `README.md` (`HEAD`)
- **Timestamp:** `2026-12-01 17:29:33 -05:00` (`2026-12-01T22:29:33Z`)
- **Commit / Ref:** `2144a924696b4c4a35c3f14fa839d48deb8c345d` (`2144a92` · `HEAD -> main`) · CI Run `46760287564` (`success`)
- **Category & SemVer Impact:** `DOCS` (`Documentation` · Breaking Changes: `None`)
- **What Was Modified (`1` file, `+22` / `-11`):** Replaced the top demo snippet in [README.md](../README.md) with an explicit 3-step **`How to Run Your Demo at $0.00`** guide covering: (1) instant laptop `make demo` with local PostgreSQL `FORCE RLS`, (2) isolated local `kind`/`minikube` GKE-parity Kubernetes cluster (`make demo-k8s-gke-local` / `-down`), and (3) public HTTPS links via GitHub Codespaces Free Tier, Render Free Blueprint, and Hugging Face Free Docker Spaces.
- **Why It Was Added:** Give prospective buyers, evaluators, and presenters immediate copy-paste commands on the repository landing page to launch any of the three zero-cost demo tiers without hunting through sub-documents.
- **Impact:** Completes turnkey zero-dollar presenter onboarding directly on the GitHub landing page while keeping `main` aligned with `v0.3.1` runtime behavior.

---

#### `RN-016` — Commit MANGOS Chronological Release Notes & Traceability Ledger (`docs/RELEASE_NOTES.md`)
- **Timestamp:** `2026-12-01 18:10:00 -05:00` (`2026-12-01T23:10:00Z`)
- **Commit / Ref:** `HEAD -> main` (following `2144a92`)
- **Category & SemVer Impact:** `DOCS` (`Documentation / Release Governance` · Breaking Changes: `None`)
- **What Was Modified (`2` files):** Added [`docs/RELEASE_NOTES.md`](RELEASE_NOTES.md) with GitHub-relative clickable subsystem links and cross-referenced it from [`CHANGELOG.md`](../CHANGELOG.md).
- **Why It Was Added:** Persist the complete chronological commit-by-commit release engineering ledger (`RN-001`..`RN-016`) directly inside version control for engineering onboarding, audit traceability, and M&A technical due diligence.
- **Impact:** Provides permanent in-repo traceability across all 5 release trains, git tags (`v0.3.0`, `v0.3.1`), diff statistics, and GitHub Actions CI/Release provenance runs (`270` tracked files total).

---

## 4. Cumulative Engineering Progression Summary

| Metric | `v0.1.0` (`RN-001`) | `v0.1.5-v2` (`RN-006`) | `v0.2.0` (`RN-010`) | `v0.3.0` (`RN-013`) | `v0.3.1+` (`RN-015` `HEAD`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Tracked Repository Files** | `124` | `126` | `197` | `265` | **`270`** |
| **Cloud Enclave Terraform Roots** | `1` (`AWS` stub) | `2` (`+Azure Gov`) | `3` (`+AWS Prod VPC`) | `5` (`+Azure AKS`, `+GCP GKE`) | **`5`** *(GCP GKE apply-hardened)* |
| **Strict-Linted Helm Profiles** | `3` | `3` | `5` | `7` | **`8`** *(+`$0` local GKE parity)* |
| **Automated Pytest Suite (`>=95%` Cov)** | Baseline 3-Tier | 3-Tier + Load/Chaos | +`INF-01..20` Policy & Live TS TCP | **`138` tests** (`95.79%` cov, Fuzz + Playwright) | **`139` tests** (`95.79%` cov) |
| **Supply-Chain & OSS Hygiene** | Unpinned `pyproject` | Unpinned `pyproject` | `requirements.lock` + SHA Actions | CycloneDX 1.5 SBOM (`50` pkgs, `0` strong copyleft) | **Lockstep `0.3.1` + `Valkey 8.0` (`BSD-3-Clause`)** |
| **Zero-Dollar (`$0.00`) Demo Modes** | CLI runners only | CLI + static HTML | CLI + Admin SDK | `make demo` + Docker + Codespaces + Render | **+ `make demo-k8s-gke-local` + HF Docker Space** |
