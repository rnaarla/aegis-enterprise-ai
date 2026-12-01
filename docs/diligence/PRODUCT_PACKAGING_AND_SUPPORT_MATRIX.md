# Aegis Enterprise AI — Product Packaging, SKU Consolidation & Support Matrix

> **Diligence Cross-Reference:** Directly addresses **PE Technical Due Diligence Assessment Section 1** (*"Product scope and architecture: 12 modules != 12 shipped products; external technology surface; module-to-owner/RTO/RPO/EOS mapping"*), **Section 8** (*"Commercial and licensing risk"*), and **Section 13** (*"Operational key-person and maintainability risk"*).
>
> **Scope & Honesty Qualification (`RULE[user_global]`):**
> - **Commercial Deployment Baseline:** As of repository inspection, Aegis has **`0` live commercial customer production deployments and `USD 0` contracted ARR** verifiable from source control. Any signed design-partner LOIs, paid 4-week PoV SOWs, or commercial Order Forms are tracked strictly as **`Off-Repo VDR Deliverables (Required at Deal Confirmatory Stage)`**.
> - **RTO / RPO Qualification:** All RTO and RPO figures below are **Architectural Design Targets** backed by Multi-AZ Terraform configurations (`deploy/terraform/design_partner_aws_vpc/main.tf`, `deploy/terraform/design_partner_azure_aks/main.tf`, `deploy/terraform/design_partner_gcp_gke/main.tf`) and `docs/RUNBOOK_BREAK_GLASS_AND_DR.md`. Live cloud failover timestamps require an executed cloud DR drill (`Off-Repo / Sandbox Confirmatory Deliverable`).

---

## 1. Executive SKU Consolidation: 1 Unified Product, 3 Core Planes

Aegis is **not** marketed, versioned, or supported as 12 standalone software products. Internally, the monorepo is partitioned into 12 hexagonal bounded contexts (`<= 500` LOC per file, zero cross-service concrete imports enforced by `tests/unit/test_architectural_boundaries.py`) strictly to maintain high cohesion and unit testability.

Externally and operationally, Aegis ships as **one unified commercial product — `Aegis Enclave Control Plane`** — packaged as a single version-locked Helm release (`deploy/helm/aegis`) and single container build (`deploy/docker/Dockerfile`, target `prod-runtime`, rootless `UID 65532`).

```mermaid
flowchart LR
    subgraph SKU["Unified Product: Aegis Enclave Control Plane (Single Helm Release)"]
        direction TB
        PA["Plane A: Identity & Zero-Trust Access<br/>(P1 SSO Broker + P2 Enclave IaC + P8 Edge Triage)"]
        PB["Plane B: Data Firewall, RLS Retrieval & PII Protection<br/>(P4 Secure RAG + P6 PII Proxy + V3 GraphRAG)"]
        PC["Plane C: Governed Action, Approval & Admin SRE<br/>(P5 MCP-ERP + P7 Approval Gate + P9 FinOps + P12 Admin/V3 Runbooks)"]
        PA --> PB --> PC
    end

    subgraph Toolkits["Optional Modernization & CI Toolkits (Detached from Live Data Plane)"]
        T1["P3: Legacy Data Ingestor (Batch ETL / Airflow / dbt)"]
        T2["P10: Shadow Replay Harness (Offline CI Release Gate)"]
        T3["P11: Architecture Scoper (Week-0 Pre-Sales / SOW CLI)"]
    end

    T1 -.->|"Batch Load"| PB
    T2 -.->|"Pre-Promotion Gate"| PC
    T3 -.->|"Sizing & OSCAL SSP"| PA
```

### Commercial SKU Tiering

| SKU Tier | License | Included Planes & Capabilities | Target Buyer / Deployment Motion |
| :--- | :--- | :--- | :--- |
| **1. Aegis Enclave Core** *(Community Open-Core)* | **Apache License 2.0** (`LICENSE`) | **Planes A + B + C** baseline (8 FastAPI runtime pods + `aegis_core` kernel + Helm/Terraform/Zarf IaC + TypeScript 6.0 Admin SDK) | Self-hosted evaluation, developer adoption, and baseline single-tenant VPC deployments |
| **2. Aegis Enterprise Edition (V3)** *(Commercial Subscription)* | **Commercial License** (`enterprise/LICENSE.ENTERPRISE`) | Everything in Enclave Core **plus** offline ES256 `aegis-entitlement+jwt` unlocked modules:<br>• **`graph_rag`**: RLS-pruned multi-hop GraphRAG (`<= 4` hops) + calibrated abstention<br>• **`automated_runbooks`**: Audited Day-2 zero-downtime key rollover, agent quarantine & VPC GameDay probes<br>• Commercial SLA, IP indemnity & `N`/`N-1` LTS patch guarantee | Regulated Financial Services, Healthcare, Defense/Gov, and PE Portfolio Bolt-Ons |
| **3. Optional Engagement Toolkits** *(Services / CI Accelerators)* | **Apache License 2.0** (`LICENSE`) | **`legacy_ingestor` (P3)**, **`shadow_replay_harness` (P10)**, **`arch_scoper` (P11)** | Activated selectively during Week-0 discovery, mainframe ETL migrations, or CI prompt-promotion pipelines; zero standing runtime overhead when disabled |

---

## 2. External Dependency Rationalization (Mandatory Core vs. Opt-In Adapters)

PE Report Section 1 flagged the apparent breadth of external technologies across the 12 modules. Because every external integration sits behind a structural `typing.Protocol` port (`packages/aegis_core/ports.py`), **a production Aegis enclave requires only four standard infrastructure primitives**; all legacy/specialized connectors remain dormant unless explicitly configured by a customer:

| Dependency Category | Systems | Requirement Tier | Operational Impact When Unconfigured |
| :--- | :--- | :--- | :--- |
| **Baseline Enclave Infrastructure** | Kubernetes (`1.30+`), PostgreSQL (`16–18`), Redis (`7.x` TLS), Upstream OIDC IdP (`JWKS`) | **Mandatory Core** (Enforced by `runtime_host/bootstrap.py`) | Fail-closed startup guard (`RuntimeError`) if missing when `AEGIS_DEMO_TWIN_ENABLED=false`. |
| **Service Mesh & Supply Chain** | Istio (`STRICT` mTLS), Kyverno (`Cosign`/`SLSA`), Zarf | **Recommended Production Hardening** (`values.yaml`) | Toggleable per cluster via `zeroTrustMesh.enabled`, `supplyChain.kyvernoPolicyEnabled`, and Zarf air-gap bundle. |
| **On-Prem GPU / Edge Inference** | `vLLM` (NVIDIA L4/A10G), `TensorRT-LLM` (Triton), `llama.cpp` (`GGUF`) | **Opt-In Adapter** (`gpuInference.enabled=false` by default) | `edge-triage-router` runs zero-GPU `DeterministicOnPremClassifierAdapter` until customer enables GPU node pool. |
| **Enterprise Workflow & SIEM Sinks** | Temporal Server, S3/Blob/GCS Object Lock, OpenTelemetry Collector, ClickHouse | **Opt-In Adapter** | Falls back cleanly to crash-durable SQLite WAL (`PRAGMA synchronous=FULL`), PostgreSQL `audit_ledger`, and bounded `O(1)` OTel ring buffer (`4,096` spans). |
| **Legacy & Domain Connectors** | SAML 2.0 XML IdP, SAP SOAP 1.2, Oracle REST, Playwright RPA, Mainframe DB2, `tesseract-ocr`, Slack/Teams | **Strictly Opt-In per Customer SOW** | Zero runtime pods, drivers, or attack surface loaded unless customer binds the specific connector URL/secret. |

---

## 3. Complete 12-Module Governance, Data-Flow, RTO/RPO & Ownership Matrix

All 8 online microservices share the unified `prod-runtime` container image (`deploy/docker/Dockerfile`), routed via `AEGIS_SERVICE_NAME` (`services/runtime_host/bootstrap.py`), and are released in lockstep under a single repository Semantic Version (`0.3.x` -> `1.0.0`).

| # | Internal Bounded Context | Commercial Plane / SKU Tier | Runtime Deployment Unit & Port | Inbound -> Outbound Data Flows | External Dependencies (`Core` vs. `Opt-In`) | Design Target RTO / RPO | Accountable Owner Role (`CODEOWNERS` -> Post-Close Role) | SemVer Support & EOS Policy |
| :- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **0** | **`packages/aegis_core/`** *(Shared Kernel)* | Core Foundation (Apache-2.0) | In-process library across all 8 runtime pods | Verified HTTP headers/JWTs -> Typed claims, `SLIRegistry` `/metrics`, `O(1)` OTel spans, `audit_ledger` rows | **Core:** `PyJWT`, `cryptography`, `psycopg`, `opentelemetry-sdk` | Inherited from hosting pod (`RTO <= 5m`, `RPO = 0` on `audit_ledger`) | `@rnaarla` -> **Principal Security & Kernel Lead** | `N` & `N-1` minor; `>= 180d` deprecation notice for `ports.py` signatures |
| **1** | **`sso_delegation_broker`** *(P1)* | **Plane A:** Identity & Access (Apache-2.0) | K8s Deployment `aegis-sso-broker` (`:8081`, 3–12 replicas, HPA+PDB) | Inbound OIDC/SAML/SSF tokens -> Outbound `<=300s` `at+jwt` (`DPoP`/`mTLS`), Redis JTI/nonce writes, PG ReBAC/audit writes | **Core:** OIDC JWKS, Redis 7 TLS, PostgreSQL<br>**Opt-In:** SAML 2.0 IdP, SCIM 2.0 source, OpenID SSF | **RTO:** `<= 2m` (Multi-AZ Redis + K8s rollout)<br>**RPO:** `0` (PG ReBAC/audit); stateless JWT re-mint on Redis cold flush via key rotation | `@rnaarla` -> **Identity & Cryptography Lead** | Tier-1 Core (`N` & `N-1` minor; 12m Major LTS; non-deprecatable core plane) |
| **2** | **`deploy/` & `airgap_verifier`** *(P2)* | **Plane A:** Identity & Access (Apache-2.0) | Terraform roots (`aws`, `azurerm`, `google`), Helm chart, Zarf bundle & pre-deploy CLI | Manifests, OCI `@sha256` digests, Cosign/SLSA bundles & SBOM -> Provisioned VPC/EKS/AKS/GKE enclave & pass/fail gate | **Core:** K8s API, Terraform `>=1.6`, Helm `3.x`<br>**Opt-In:** AWS/Azure/GCP APIs, Istio, Kyverno, Zarf | **RTO:** `<= 30m` (IaC control-plane reconcile / side-by-side DB cutover)<br>**RPO:** `0` (S3/Blob/GCS versioned `.tfstate` lockfiles) | `@rnaarla` -> **Cloud Platform & Infrastructure Lead** | Tier-1 Core (`N` & `N-1` K8s/Terraform provider compatibility window; `>= 180d` EOS notice) |
| **3** | **`legacy_ingestor` & `deploy/etl/`** *(P3)* | **Optional Modernization Toolkit** (Apache-2.0) | Batch Job / Airflow DAG (`aegis_legacy_etl_dag.py`) + dbt models (`dbt_aegis`) | Mainframe `CP037`/`COMP-3` streams, DB2 CDC, CSV, ISO 20022 `pacs.008`, PDFs -> Reconciled (`Decimal('0.00')`) PG `rag_chunks` & `rebac_tuples` | **Core (when enabled):** PostgreSQL<br>**Opt-In:** Airflow, dbt, DB2 source, `tesseract-ocr` | **RTO:** `<= 4h` (Batch watermark restart via Merkle delta sync)<br>**RPO:** `0` (Idempotent source landing bucket + checkpoint watermark) | `@rnaarla` -> **Data Engineering & Integrations Lead** | Optional Toolkit (`N` & `N-1` minor; modularly detachable per customer SOW with `180d` EOS notice) |
| **4** | **`secure_rag_engine` (+ `enterprise/aegis_enterprise/graph_rag.py`)** *(P4)* | **Plane B:** Data Firewall (Core Apache-2.0 + **Enterprise V3 `graph_rag`**) | K8s Deployment `aegis-secure-rag` (`:8084`, 3–12 replicas, HPA+PDB) | Bearer `at+jwt` + query -> `SET LOCAL ROLE aegis_app_runtime` PG `FORCE RLS` hybrid RRF + reranker + V3 GraphRAG/abstention + citation check | **Core:** PostgreSQL 16–18 (`FORCE RLS`)<br>**Opt-In:** `pgvector` HNSW (`002_optional_pgvector_hnsw.sql`), local `bge` embeddings | **RTO:** `<= 15m` (Multi-AZ RDS failover `< 2m`; side-by-side 35d PITR `<= 30m`)<br>**RPO:** `0` (Multi-AZ sync) / `<= 5m` (35d PITR window) | `@rnaarla` -> **Data Firewall & Retrieval Lead** | Tier-1 Core + V3 Flagship (`N` & `N-1` minor; 12m Major LTS; reversible SQL migrations) |
| **5** | **`mcp_erp_bridge`** *(P5)* | **Plane C:** Governed Action (Apache-2.0) | K8s Deployment `aegis-mcp-erp-bridge` (`:8085`, 2+ replicas, PDB) | JSON-RPC 2.0 MCP tool call + `at+jwt` + ETag -> Rate-limited/AIMD-governed SOAP 1.2 / REST / RPA call + SQLite WAL outbox + `audit_ledger` | **Core:** PostgreSQL (`audit_ledger`), SQLite WAL PVC<br>**Opt-In:** SAP SOAP 1.2, Oracle REST, Playwright worker | **RTO:** `<= 5m` (Pod reschedule + WAL outbox replay)<br>**RPO:** `0` (`PRAGMA synchronous=FULL` idempotency outbox prevents duplicate POs) | `@rnaarla` -> **Runtime & Enterprise Integrations Lead** | Tier-1 Core (`N` & `N-1` minor; individual ERP connectors carry `180d` deprecation notice) |
| **6** | **`pii_unmasking_proxy`** *(P6)* | **Plane B:** Data Firewall (Apache-2.0) | K8s Deployment `aegis-pii-unmasking-proxy` (`:8086`, 2+ replicas, PDB) | Raw chat/tool payload -> KMS/HKDF AES-256-GCM + Feistel FPE + Aho-Corasick masked prompt -> Upstream LLM -> Exfiltration guard -> Rehydrated response | **Core:** Redis 7 TLS (encrypted L2 vault), KMS KEK, PostgreSQL (`audit_ledger`)<br>**Opt-In:** Cloud/Local LLM, local ONNX/Presidio NER | **RTO:** `<= 2m` (Stateless pod + Multi-AZ Redis L2 ciphertext store)<br>**RPO:** `0` for committed responses; active 1h SSE session re-masks on retry | `@rnaarla` -> **Privacy & Cryptography Lead** | Tier-1 Core (`N` & `N-1` minor; 12m Major LTS; FPE/Vault wire format versioned `v1`/`v2`) |
| **7** | **`temporal_approval_gate`** *(P7)* | **Plane C:** Governed Action (Apache-2.0) | K8s Deployment `aegis-temporal-approval-gate` (`:8087`, 2+ replicas, PDB) | High-value ERP mutation -> Durable M-of-N workflow + Slack/Teams HMAC card -> WebAuthn FIDO2 (`UV=1`) + `STATE_ETAG` check -> `mcp_erp_bridge` | **Core:** SQLite WAL PVC, PostgreSQL (`audit_ledger`)<br>**Opt-In:** Temporal Server cluster (`AESGCMPayloadCodec`), Slack/Teams webhooks | **RTO:** `<= 10m` (Temporal cluster / WAL workflow resume)<br>**RPO:** `0` (`PRAGMA synchronous=FULL` WAL / Temporal PG persistence) | `@rnaarla` -> **Workflow & Governance Lead** | Tier-1 Core (`N` & `N-1` minor; Temporal workflow versioning preserves in-flight `72h` approvals) |
| **8** | **`edge_triage_router`** *(P8)* | **Plane A:** Identity & Access (Apache-2.0) | K8s Deployment `aegis-edge-triage-router` (`:8088`, 2+ CPU pods + optional `vllm` GPU Deployment) | Prompt + `at+jwt` -> Sensitivity classification (`HOT`/`WARM`/`COLD`) + conformal cascade + consistent-hash GPU route (fail-closed `503` on overload) | **Core:** PostgreSQL (`audit_ledger`)<br>**Opt-In:** `vLLM` (`Qwen2.5-8B-AWQ`), Triton `TensorRT-LLM`, `llama.cpp` `GGUF` | **RTO:** `<= 2m` (CPU router) / `<= 8m` (GPU node scale-up + PVC weight mount)<br>**RPO:** `0` (Stateless classification; model weights on read-only PVC) | `@rnaarla` -> **AI Runtime & Inference Lead** | Tier-1 Core (`N` & `N-1` minor; `LocalTriageModelPort` decouples model weight lifecycle) |
| **9** | **`finops_telemetry`** *(P9)* | **Plane C:** Governed Action (Apache-2.0) | K8s Deployment `aegis-finops-telemetry` (`:8089`, 2+ replicas, PDB) | Pre-flight token/cost reservation & OTel `gen_ai.*` spans -> 80% local step-down / 100% hard-stop, Welford anomaly alerts, `FOCUS 1.0` & billing webhooks | **Core:** SQLite WAL / PostgreSQL<br>**Opt-In:** OTLP HTTP Collector, ClickHouse (`clickhouse_finops_schema.sql`), Stripe/Orb/Metronome | **RTO:** `<= 5m` (Pod restart + WAL budget state reload)<br>**RPO:** `0` on committed WAL budget reservations; bounded `4,096`-span OTel ring during collector outage | `@rnaarla` -> **Platform SRE & FinOps Lead** | Tier-1 Core (`N` & `N-1` minor; `FOCUS 1.0` schema backward-compatible across minor releases) |
| **10** | **`shadow_replay_harness`** *(P10)* | **Optional CI & Release Gate Toolkit** (Apache-2.0) | Offline CI / Pre-Promotion Runner (invoked by `admin_control_plane` & CI) | Scrubbed historical JSONL corpus (`500` tickets) + candidate prompt -> DAG trajectory score, Rogan-Gladen calibrated judge & Paired Bootstrap `CI99` gate | **Core:** Python stdlib + `aegis_core`<br>**Opt-In:** Candidate LLM judge endpoint | **RTO:** `N/A — Offline CI Gate` (Re-runnable deterministically in `< 5s` locally)<br>**RPO:** `0` (Git-committed / SHA-256 content-addressed benchmark JSONL) | `@rnaarla` -> **Evaluation & Quality Engineering Lead** | Optional Toolkit (`N` & `N-1` minor; `180d` EOS notice) |
| **11** | **`arch_scoper`** *(P11)* | **Optional Pre-Sales & Discovery Toolkit** (Apache-2.0) | CLI / Ephemeral Scoping API (`/v1/scoper/sow`, excluded from prod enclave data path) | CISO/CFO/Ops discovery constraints -> Readiness score (`0–100`), GPU SKU sizing, OSCAL `1.1.2` SSP JSON & 4-week pilot SOW | **Core:** Python stdlib + Pydantic (zero external DB/network dependencies) | **RTO:** `N/A — Stateless Pre-Sales CLI`<br>**RPO:** `N/A` (Outputs exported directly to Markdown/JSON artifacts) | `@rnaarla` -> **Solutions Architecture Lead** | Optional Toolkit (`N` & `N-1` minor; `90d` EOS notice; zero customer runtime impact) |
| **12** | **`admin_control_plane`, `apps/admin_portal` (+ `enterprise/aegis_enterprise/automated_runbooks.py`)** *(P12)* | **Plane C:** Governed Action (Core Apache-2.0 + **Enterprise V3 `automated_runbooks`**) | K8s Deployment `aegis-admin-control-plane` (`:8092`, 2+ replicas, PDB) + TypeScript 6.0 SDK | Admin `at+jwt` (`admin:control_plane`) -> Prompt/config WAL, canary auto-rollback, Two-Person KMS secret rotation, SCIM 2.0, Policy Explain, 7y JWS WORM bundle & V3 runbooks | **Core:** PostgreSQL (`audit_ledger`), SQLite WAL<br>**Opt-In:** S3/Blob/GCS Object Lock (`COMPLIANCE`), KMS | **RTO:** `<= 5m` (Control-plane pod restart; data-plane Planes A & B continue serving autonomously if Admin pod restarts)<br>**RPO:** `0` (PG `audit_ledger` + 7y S3 Object Lock WORM) | `@rnaarla` -> **Platform SRE & Control-Plane Lead** | Tier-1 Core + V3 Flagship (`N` & `N-1` minor; 12m Major LTS; `7-year` WORM verifier compatibility) |

---

## 4. Versioning, Support Window & End-of-Support (EOS) Policy

### 4.1 Semantic Versioning (`MAJOR.MINOR.PATCH`)
1. **Lockstep Release Train:** All 8 Kubernetes runtime deployments, `packages/aegis_core`, `enterprise/aegis_enterprise`, `apps/admin_portal`, and the Helm chart (`deploy/helm/aegis/Chart.yaml`) are tagged and attested together via `.github/workflows/release.yml` to eliminate cross-service version-skew matrices.
2. **Database Schema Forward/Backward Compatibility:** All PostgreSQL schema changes follow the **Expand -> Migrate App -> Contract** pattern (`docs/RUNBOOK_BREAK_GLASS_AND_DR.md` Section 2.2) with tested reversible `UP`/`DOWN` migrations (`services/secure_rag_engine/store.py`) so `N` and `N-1` application pods coexist safely during rolling upgrades or `helm rollback`.

### 4.2 Supported Release Window & Patch SLAs
| Release Stream | Active Maintenance Window | Security Vulnerability Remediation Target (per `SECURITY.md`) |
| :--- | :--- | :--- |
| **Current Minor (`N`)** | Full bug fixes, CVE patches, and additive features | **Critical (`CVSS >= 9.0`):** `<= 7` days · **High (`7.0–8.9`):** `<= 14` days · **Medium (`4.0–6.9`):** `<= 30` days |
| **Previous Minor (`N-1`)** | Security patches & SEV-1/SEV-2 stability backports for **6 months** after `N` GA | **Critical (`CVSS >= 9.0`):** `<= 7` days · **High (`7.0–8.9`):** `<= 14` days |
| **Major LTS (`v1.x` Final Minor)** | Security & regression backports for **12 months** following `v2.0.0` GA | Critical & High CVEs + offline `aegis-entitlement+jwt` compatibility |
| **End-of-Support (`<= N-2`)** | Unsupported; upgrade to `N-1` or `N` required | Advisory notification only |

### 4.3 Deprecation & End-of-Support (EOS) Governance
1. **Core Planes (Planes A, B, C) & `aegis_core/ports.py`:** Breaking changes to HTTP routes (`/v1/*`), JWT claim schemas, SQL RLS policies, or `Protocol` ports are **prohibited within a Major version** and require:
   - Minimum **180 calendar days** written advance notice in `CHANGELOG.md` and release notes;
   - At least **two (2) Minor releases** emitting structured deprecation headers (`Sunset` / `Deprecation` RFC 8594) alongside parallel `v1`/`v2` route support; and
   - Automated migration scripts verified in CI.
2. **Optional Engagement Toolkits (`P3`, `P10`, `P11`) & Specialized ERP Connectors:** Because optional toolkits are decoupled from the online Zero-Trust request path, unused connectors may be retired at a Major version boundary with **180 days' notice** (or **90 days** for pre-sales `arch_scoper` templates) while remaining permanently available in customer Git history under Apache License 2.0.

---

## 5. Bus-Factor Mitigation & Post-Acquisition Engineering Staffing Plan

PE Report Section 13 rightly notes that pre-acquisition commits originate from a single primary architect (`@rnaarla` in `.github/CODEOWNERS`). To de-risk post-close handover (`100-Day Technical Stabilization Plan`):

1. **Zero Tribal Build State:** Full environment bootstrap, static typechecking, Helm/Terraform validation, 8-service production-mode verification, chaos GameDay probes, and `>= 95%` coverage tests execute deterministically from a clean checkout via `make verify-all` (`Makefile` / `.github/workflows/ci.yml`).
2. **Minimum Viable Post-Close Pod (4 FTE Engineers):** Rather than staffing 12 separate teams for 12 folders, the 3-Plane consolidation maps cleanly to a **4-engineer core pod**:
   - **1x Principal Security & Identity Engineer:** Owns `aegis_core` crypto/edition kernel + Plane A (`sso_delegation_broker`, `airgap_verifier`).
   - **1x Staff Data Firewall & Applied AI Engineer:** Owns Plane B (`secure_rag_engine`, `pii_unmasking_proxy`, `enterprise/aegis_enterprise/graph_rag.py`, `edge_triage_router`, `shadow_replay_harness`).
   - **1x Senior Distributed Systems & Integrations Engineer:** Owns Plane C workflows (`mcp_erp_bridge`, `temporal_approval_gate`, `legacy_ingestor`).
   - **1x Senior Cloud Infrastructure & SRE Engineer:** Owns Plane C control/FinOps (`admin_control_plane`, `finops_telemetry`, `enterprise/aegis_enterprise/automated_runbooks.py`, `deploy/terraform/*`, `deploy/helm/aegis`).
