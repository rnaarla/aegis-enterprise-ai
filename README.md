# Aegis Enterprise AI — Open-Core Zero-Trust Agent Runtime & Design-Partner Enclave

[![Aegis Zero-Trust CI](https://github.com/rnaarla/aegis-enterprise-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/rnaarla/aegis-enterprise-ai/actions/workflows/ci.yml)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/rnaarla/aegis-enterprise-ai?quickstart=1)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B%20%7C%20mypy%20--strict-blue)
![TypeScript 6.0](https://img.shields.io/badge/typescript-6.0%20strict-3178c6)
![PostgreSQL FORCE RLS](https://img.shields.io/badge/postgresql-FORCE%20RLS%20%2B%20Zanzibar%20CTE-336791)
![Open-Core License](https://img.shields.io/badge/license-Apache--2.0%20Core%20%2B%20Enterprise-informational)

**Aegis Enterprise AI** is an open-core reference architecture, Zero-Trust agent control plane, and single-tenant design-partner enclave spanning **12 bounded-context enterprise AI modules**. It is architected to evaluate and deploy as a **standalone customer-hosted AI governance platform**, a **modular M&A security/orchestration bolt-on**, or a **repeatable 4-week pilot foundation** for operating partners and technical services teams.

* **Self-Contained Proof-of-Value Mode (`values-demo.yaml` / `AEGIS_DEMO_TWIN_ENABLED=true`):** Boots an isolated **Meridian Global Financial** digital twin (OIDC/SAML 2.0 test IdP, SAP SOAP 1.2 simulator, `CP037`/`CP1140` `RECFM=VB` COBOL streams, ISO 20022 `pacs.008` wires, multi-clearance corpus, and 500 historical tickets) for deterministic local evaluation and CI verification.
* **Single-Tenant Design-Partner Enclave (`values-design-partner.yaml` / `deploy/terraform/design_partner_aws_vpc/`):** Wires all 8 containerized FastAPI services (`AEGIS_DEMO_TWIN_ENABLED=false`) to private AWS EKS (`g6.xlarge` NVIDIA L4 GPU pool for `vLLM`), Multi-AZ RDS PostgreSQL (`FORCE ROW LEVEL SECURITY`), ElastiCache Redis 7 (TLS JTI revocation & cross-pod DPoP replay store), AWS KMS, and external OIDC JWKS endpoints.

---

## How to Run Your Demo at `$0.00`

Evaluate all 12 modules interactively in your browser (`/ui`) with **zero external API keys, cloud charges, or `.env` setup**. Every screen discloses what executes against live kernel primitives versus what is simulated by the Meridian twin; see [`docs/DEMO_WALKTHROUGH.md`](docs/DEMO_WALKTHROUGH.md) for the **8–10 minute presenter script** and **honest boundary disclosure table**.

### 1. Instant Guided Buyer UI on Your Laptop (Real PostgreSQL `FORCE RLS`, Zero Docker Required)
```bash
git clone https://github.com/rnaarla/aegis-enterprise-ai.git
cd aegis-enterprise-ai
python3 -m venv .venv && .venv/bin/pip install -r requirements.lock && .venv/bin/pip install --no-deps -e .
make demo
# Opens http://127.0.0.1:8080/ui (auto-starts local Unix-socket Postgres FORCE RLS if initdb is installed, else disclosed In-Memory Fallback)
# Optional 2s JSON preflight: make demo-check
# Optional Docker Compose stack (pgvector PG17 NOBYPASSRLS + Valkey 8.0 + UID 65532 workbench): make demo-docker
```

### 2. Local Kubernetes GKE-Parity Cluster (`$0.00` via `kind` or `minikube` — Start Docker Desktop First)
Deploys all **8 rootless `UID 65532` `prod-runtime` Kubernetes pods** (`AEGIS_DEMO_TWIN_ENABLED=false`) with GKE Workload Identity `ServiceAccount` annotations, `NetworkPolicy`, `PodDisruptionBudget`, `pgvector:pg17` (`FORCE ROW LEVEL SECURITY` + `NOBYPASSRLS`), and `Valkey 8.0` (`noeviction`) into an isolated local cluster (`aegis-gke-local`, pinned via `--context` so existing kubeconfig contexts are never touched):
```bash
open -a Docker             # macOS: wait ~15s for Docker Desktop daemon to start (`kind` or `minikube` supported)
make demo-k8s-gke-local    # Builds prod-runtime image, boots `aegis-gke-local`, and installs Helm GKE-parity overlay
make demo-k8s-gke-local-down   # Tear down anytime to free local RAM ($0.00)
```

### 3. Shareable Public HTTPS URL for Remote Buyers (`$0.00`)
* **GitHub Codespaces Free Tier (Includes Real PostgreSQL `FORCE RLS`):** Open [`https://codespaces.new/rnaarla/aegis-enterprise-ai?quickstart=1`](https://codespaces.new/rnaarla/aegis-enterprise-ai?quickstart=1) ([`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json)), run `make demo`, and forward port `8080`.
* **Render 24/7 Free Blueprint:** Open [`https://render.com/deploy?repo=https://github.com/rnaarla/aegis-enterprise-ai`](https://render.com/deploy?repo=https://github.com/rnaarla/aegis-enterprise-ai) (uses [`render.yaml`](render.yaml) `plan: free`, or Railway via [`railway.json`](railway.json)).
* **Hugging Face Free Docker Space (`2 vCPU / 16 GB RAM`, No Card Required):** Follow the 3-line push steps in [`deploy/spaces/README.md`](deploy/spaces/README.md).
* **Instant State Reset:** Click **Reset Demo State** in `/ui` or call `POST /v1/demo/reset` between buyer sessions.

---

## Open-Core Licensing & Edition Matrix

| Tier | Directory Scope | License | Included Capabilities |
| :--- | :--- | :--- | :--- |
| **Community Core** | `packages/`, `services/`, `enterprise_twin/`, `apps/`, `deploy/` | **Apache License 2.0** ([`LICENSE`](LICENSE)) | Core `aegis_core` kernel & `Protocol` ports, all 12 baseline bounded-context services, Meridian PoV Twin, TypeScript 6.0 Portal SDK, Helm/Zarf/Terraform manifests, and benchmark/verification suites. |
| **Enterprise Edition (V3)** | `enterprise/` | **Commercial License** ([`enterprise/LICENSE.ENTERPRISE`](enterprise/LICENSE.ENTERPRISE)) | Offline ES256 `aegis-entitlement+jwt` gated modules (`packages/aegis_core/edition.py`):<br>• **`aegis_enterprise.graph_rag`:** RLS-filtered multi-hop entity-relationship GraphRAG (`<= 4` hops) + calibrated relevance-floor RAG abstention.<br>• **`aegis_enterprise.automated_runbooks`:** Cryptographically audited Day-2 SRE runbooks (zero-downtime key rollover verification, compromised-agent quarantine, live VPC GameDay probes). |

Static AST boundary tests ([`tests/unit/test_architectural_boundaries.py`](tests/unit/test_architectural_boundaries.py)) guarantee `packages/aegis_core` and `services/*` have **zero imports** from `enterprise/*` or `enterprise_twin/*`.

---

## System Architecture

```mermaid
flowchart TB
    subgraph Perimeter["Identity, Sender-Constrained Auth & Edge Triage"]
        IdP["Upstream OIDC JWKS / SAML2 / OpenID SSF"]
        Broker["P1: RFC 8693 + DPoP + mTLS + RAR + Subdelegation"]
        Triage["P8: vLLM AWQ 8B Client + Conformal Cascade + Hash Ring"]
        Portal["P12: Admin Control Plane (Canary + SCIM2 + Explain + WORM)"]
    end

    subgraph Runtime["Agent Runtime Services (Private VPC Enclave - P2)"]
        PII["P6: Bijective Feistel FPE + Aho-Corasick + Exfiltration Guard"]
        Gate["P7: M-of-N Quorum + Four-Eyes SoD + WebAuthn FIDO2"]
        RAG["P4: Postgres FORCE RLS + Reranker + V3 GraphRAG/Abstention"]
        MCP["P5: WSDL-to-MCP + AIMD Limiter + Saga Compensation"]
        Ingest["P3: COBOL VB/ODO/REDEFINES + ISO 20022 + Embedded OCR"]
    end

    subgraph StateAndGovernance["Stateful Stores, Evaluation & FinOps"]
        PG["PostgreSQL 16-18 (FORCE RLS + Append-Only Hash Audit)"]
        Redis["Redis 7 TLS (JTI Revocation + Cross-Pod DPoP Nonces)"]
        FinOps["P9: Authenticated Tenant Budgets + FOCUS 1.0"]
        Shadow["P10: 500-Ticket Replay + Bootstrap CI99"]
        Scoper["P11: GPU SKU Optimizer + OSCAL SSP + 4-Week SOW"]
    end

    IdP <-->|"OIDC JWKS / SSF SET"| Broker
    Broker <-->|"SET NX EX / Pipelines"| Redis
    Broker -->|"300s DPoP/Bearer at+jwt"| Triage
    Triage -->|"Sensitivity Route"| PII
    Broker -->|"Verified Claims"| RAG
    Ingest -->|"Merkle Delta + ReBAC"| PG
    RAG <-->|"SET LOCAL ROLE aegis_app_runtime"| PG
    Gate -->|"FIDO2 UV=1 + ETag Check"| MCP
    Runtime -->|"OpenMetrics + Ring-Buffered OTLP"| FinOps
    Portal -->|"Shadow Gate + Canary"| Shadow
```

---

## Reproducible Single-Host Empirical Benchmarks

Rather than unverified latency claims, all in-repo microbenchmarks are generated deterministically via `make benchmark` ([`benchmarks/run_benchmarks.py`](benchmarks/run_benchmarks.py)) and committed to [`benchmarks/latest_benchmark_report.md`](benchmarks/latest_benchmark_report.md) / [`.json`](benchmarks/latest_benchmark_report.json).

*Reference run on `Darwin arm64` (`14` logical CPUs, Python `3.14.6`, local Unix-socket PostgreSQL; excludes external WAN/IdP/KMS/SAP network RTT and physical GPU token generation):*

| Measured Workload | Iterations | Workers | `p50` (ms) | `p95` (ms) | `p99` (ms) | Throughput (`ops/s`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **RFC 8693 + ES256 DPoP Token Exchange** | 120 | 1 | `0.706` | `0.965` | `1.079` | `1,340.8` |
| **2,500-Term Aho-Corasick + Bijective Feistel FPE + AES-GCM** | 200 | 1 | `0.408` | `0.593` | `0.696` | `2,295.4` |
| **Live PostgreSQL `FORCE RLS` + 8-Hop Zanzibar CTE + Hybrid RRF** | 80 | 8 | `13.225` | `20.901` | `24.714` | `554.6` |
| **AIMD Congestion Fast-Shed Admission Check** | 500 | 1 | `0.006` | `0.007` | `0.013` | `158,591.7` |
| **COBOL `CP037` `COMP-3` + `RECFM=VB` Decode (50-rec batch)** | 100 | 1 | `1.905` | `2.034` | `2.083` | `523.8` |
| **500-Ticket Shadow Replay + 300-Resample Bootstrap `CI99`** | 10 | 1 | `2.919` | `3.261` | `3.261` | `333.2` |

---

## 12-Module Implementation Matrix & Scope Qualification

| # | Module | Path | Verified In-Repo Implementation | Customer-VPC Cutover Scope |
| :- | :--- | :--- | :--- | :--- |
| **1** | **SSO & Delegation Broker** | `services/sso_delegation_broker/` | RFC 8693 Token Exchange (`at+jwt`, `<=300s`), `RemoteOIDCJWKSIdentityProvider` (`oidc_provider.py`), **W3C XML-DSig (`exc-c14n`) SAML 2.0 SP** (`saml_provider.py` with XSW/replay guards), **per-hop RFC 9449 DPoP & RFC 8705 mTLS** across resource servers, **SCIM 2.0 `/Users` & `/Groups` CRUD** with PostgreSQL ReBAC + revocation cascade, **granular per-tool MCP scopes**, nested `act` subdelegation (`<=3` hops), RFC 9396 RAR, OpenID SSF receiver | Connect corporate Okta/Entra/Ping JWKS & SAML IdP metadata; deploy SPIRE for X.509 workload SVIDs |
| **2** | **Private VPC & Air-Gap IaC** | `deploy/` & `services/airgap_verifier/` | 4-profile Helm chart (incl. `vllm-gpu-deployment.yaml`, **Istio `STRICT` mTLS `PeerAuthentication` + SPIFFE `AuthorizationPolicy`**, `gameday-job.yaml` & `GET/POST /v1/ops/drain`), 8-image `@sha256` Zarf spec, offline Cosign/SLSA/SBOM verifier, **provider-backed AWS Design-Partner Terraform** (`deploy/terraform/design_partner_aws_vpc/`) | Execute `terraform apply` against customer AWS account; sign built OCI images via KMS Cosign |
| **3** | **Legacy Data Ingestor** | `services/legacy_ingestor/` & `deploy/etl/` | Binary `CP037`/`CP500`/`CP1140` EBCDIC + `COMP-3`, z/OS `RECFM=VB` + `ODO`/`REDEFINES`, **Mainframe DB2 watermark CDC port**, **messy CSV normalizer + dead-letter quarantine**, **`Decimal('0.00')` control-total reconciliation gate**, **Airflow DAG + dbt models**, ISO 20022 `pacs.008`, `pypdf` + embedded `tesseract` OCR, Merkle delta sync | Bind customer z/OS DB2 JDBC/ODBC driver or batch S3/SFTP landing bucket |
| **4** | **Row-Level Secure RAG (+ V3 GraphRAG)** | `services/secure_rag_engine/` & `enterprise/` | Live PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` (`NOBYPASSRLS`), 8-hop recursive Zanzibar group CTE, MAC clearance & `ethical_wall_deny` barriers, metadata filters (`department_filter`, `source_systems`), **calibrated RAG abstention (`min_relevance_score`)**, RRF hybrid search, cross-encoder reranker, citation verifier, + **Enterprise V3 GraphRAG** | Enable `pgvector` HNSW index (`002_optional_pgvector_hnsw.sql`) & bind on-prem embedding endpoint |
| **5** | **MCP-to-ERP Bridge** | `services/mcp_erp_bridge/` | JSON-RPC 2.0 MCP server, SOAP 1.2 + WS-Security + `BAPIRET2` ACL, **OpenAPI 3.x REST -> MCP compiler**, **Oracle EBS/Fusion connector**, **governed headless browser RPA fallback** (origin allowlist + hidden-DOM injection stripping), **`O(1)` token-bucket + `429 Retry-After` limiter**, AIMD limiter, WAL idempotency, Multi-ERP Saga | Point `AEGIS_SAP_SOAP_ENDPOINT_URL` / Oracle REST endpoints & attach Playwright worker pool if RPA enabled |
| **6** | **PII Unmasking Proxy** | `services/pii_unmasking_proxy/` | Sync & non-blocking SSE `/v1/chat/completions` proxy, **multi-replica encrypted L2 Redis session vault** (`0` plaintext bytes in Redis), **RFC 4122 v4 deterministic UUID swapping**, **bijective Feistel Luhn PAN + IRS SSN FPE**, **`ContextualNERModelPort` + HIPAA PHI adapter**, `O(L + Z)` Aho-Corasick, allowlisted `tool_calls` rehydration, exfiltration firewall | Inject KMS-wrapped 256-bit `master_kek`, Redis 7 TLS URL & local ONNX/Presidio NER weights if desired |
| **7** | **Async Approval Gate** | `services/temporal_approval_gate/` | `temporalio` workflow/signal definitions (`AESGCMPayloadCodec`) + **`LiveTemporalClientBridge`**, SQLite WAL state + persistent FIDO2 passkey registry, M-of-N quorum, Four-Eyes SoD, W3C WebAuthn ES256 `UV=1` step-up, **Slack & Microsoft Teams HMAC-SHA256 webhooks**, SAP `STATE_ETAG` anti-TOCTOU check | Connect production Temporal Server cluster & register Slack / Microsoft Teams webhook URLs |
| **8** | **Edge Quantized Triage** | `services/edge_triage_router/` | `vLLM` AWQ 8B (`VLLMGuidedJSONClassifierAdapter`), **NVIDIA Triton `TensorRT-LLM` (`FP8`/`INT4`)**, **`llama.cpp` `Q4_K_M` GGUF edge adapter**, **`FailoverChatBackend` automatic cloud-to-local fallback** with OTel `gen_ai.*` spans, conformal cascade, bounded-load consistent hash ring, Multi-LoRA, fail-closed `503` WFQ lanes | Stage `Qwen2.5-8B-Instruct-AWQ` / TensorRT / GGUF weights onto read-only PVC |
| **9** | **FinOps & ROI Telemetry** | `services/finops_telemetry/` | Authenticated & tenant-isolated `/v1/finops/*` API, **multi-replica WAL-shared `AtomicBudgetGovernor`** (80% step-down / 100% hard-stop), **`SilentFailureHealthMonitor`** (`HTTP 200` empty-RAG / ungrounded / reprompt / escalation alerts), **`UsageBasedBillingMeter`** (pre-paid commit drawdown + signed Stripe/Orb/Metronome webhooks), Welford Z-score, FOCUS 1.0 | Point `AEGIS_OTLP_HTTP_ENDPOINT` at OpenTelemetry Collector & billing webhook sink |
| **10** | **Shadow Replay Harness** | `services/shadow_replay_harness/` | **`ProductionLogDatasetCurator`** (PII-scrubbed + shingle Jaccard dedup + SHA-256 digest), **multi-step DAG trajectory grader**, **`CalibratedLLMJudge`** (Cohen's `kappa` + Rogan-Gladen debiasing + `BusinessMetricSpec` KPIs), 500-ticket `t_0` shadow replay, Paired Bootstrap `CI99`, `DarkTrafficShadowMirror` | Feed scrubbed production interaction JSONL exports into nightly CI shadow promotion pipeline |
| **11** | **Architecture Scoper** | `services/arch_scoper/` | **`StakeholderDiscoverySession`** (CISO/CFO/Ops contradiction solver, `0-100` readiness score & executive hype-to-4-week pilot matrix), `/v1/scoper/sow` FastAPI service, **dynamic module-accurate Mermaid diagrams**, GPU SKU optimizer, OSCAL 1.1.2 SSP, EU AI Act dossier, Monte Carlo simulator | Run stakeholder discovery synthesis during Week-0 customer scoping workshops |
| **12** | **Admin Control Plane (+ V3 Runbooks)** | `services/admin_control_plane/`, `apps/admin_portal/` & `enterprise/` | SQLite WAL prompt & **self-serve `RuntimeTenantConfig` (`/v1/admin/config`)**, shadow-gated promotion, progressive canary auto-rollback, Two-Person KMS secret rotation, **SCIM 2.0 `/Users` & `/Groups`**, Policy Explain, JWS WORM export, TypeScript 6.0 SDK, **`make gameday-chaos` VPC chaos runner**, + **V3 Runbooks** | Bind S3 Object Lock (`COMPLIANCE`) bucket for WORM SIEM bundles & enable weekly `chaosGameday` CronJob |

---

## Quickstart, Benchmarks & Design-Partner Enclave Verification

```bash
# 1. Create virtualenv and install runtime + dev dependencies (pinned in requirements.lock)
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
npm --prefix apps/admin_portal ci

# 2. Run strict static analyzers & IaC validators (mypy --strict + tsc 6.0 + ruff + 4 Helm profiles + 3 TF roots)
make typecheck lint helm-lint tf-validate

# 3. Boot all 8 Helm-rendered services in strict production mode (AEGIS_DEMO_TWIN_ENABLED=false) against live Postgres RLS
make verify-design-partner

# 4. Regenerate empirical single-host latency & throughput benchmark artifacts
make benchmark

# 5. Run full release gate (enforces >= 95% statement coverage across packages, services, enterprise & twin)
make verify-all
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the concentric Hexagonal + Open-Core dependency rings, applied engineering patterns, and YAGNI ADRs.

---

## License

* Core platform (`packages/`, `services/`, `enterprise_twin/`, `apps/`, `deploy/`): **Apache License 2.0** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
* Commercial V3 extensions (`enterprise/`): **Aegis Enterprise Edition Commercial License** — see [`enterprise/LICENSE.ENTERPRISE`](enterprise/LICENSE.ENTERPRISE).
