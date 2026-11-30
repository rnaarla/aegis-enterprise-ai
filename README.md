# Aegis Enterprise AI — Open-Core Zero-Trust Agent Runtime & Design-Partner Enclave

[![Aegis Zero-Trust CI](https://github.com/rnaarla/aegis-enterprise-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/rnaarla/aegis-enterprise-ai/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B%20%7C%20mypy%20--strict-blue)
![TypeScript 6.0](https://img.shields.io/badge/typescript-6.0%20strict-3178c6)
![PostgreSQL FORCE RLS](https://img.shields.io/badge/postgresql-FORCE%20RLS%20%2B%20Zanzibar%20CTE-336791)
![Open-Core License](https://img.shields.io/badge/license-Apache--2.0%20Core%20%2B%20Enterprise-informational)

**Aegis Enterprise AI** is an open-core reference architecture, security control plane, and single-tenant design-partner enclave spanning **12 bounded-context enterprise AI modules**.

* **Self-Contained Proof-of-Value Mode (`values-demo.yaml` / `AEGIS_DEMO_TWIN_ENABLED=true`):** Boots an isolated **Meridian Global Financial** digital twin (OIDC/SAML 2.0 test IdP, SAP SOAP 1.2 simulator, `CP037`/`CP1140` `RECFM=VB` COBOL streams, ISO 20022 `pacs.008` wires, multi-clearance corpus, and 500 historical tickets) for deterministic local evaluation and CI verification.
* **Single-Tenant Design-Partner Enclave (`values-design-partner.yaml` / `deploy/terraform/design_partner_aws_vpc/`):** Wires all 8 containerized FastAPI services (`AEGIS_DEMO_TWIN_ENABLED=false`) to private AWS EKS (`g6.xlarge` NVIDIA L4 GPU pool for `vLLM`), Multi-AZ RDS PostgreSQL (`FORCE ROW LEVEL SECURITY`), ElastiCache Redis 7 (TLS JTI revocation & cross-pod DPoP replay store), AWS KMS, and external OIDC JWKS endpoints.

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
| **1** | **SSO & Delegation Broker** | `services/sso_delegation_broker/` | RFC 8693 Token Exchange (`at+jwt`, `<=300s`), `RemoteOIDCJWKSIdentityProvider` (`oidc_provider.py`), RFC 9449 DPoP with Redis `SET NX EX` cross-pod anti-replay, RFC 8705 mTLS thumbprints, nested `act` subdelegation (`<=3` hops), RFC 9396 RAR, OpenID SSF receiver, authenticated `/v1/keys/rotate` & `/v1/oauth/revoke` | Connect corporate Okta/Entra JWKS URI & SAML SP proxy; deploy SPIRE for X.509 workload SVIDs |
| **2** | **Private VPC & Air-Gap IaC** | `deploy/` & `services/airgap_verifier/` | 4-profile Helm chart (incl. `vllm-gpu-deployment.yaml` & `GET/POST /v1/ops/drain`), 8-image `@sha256` Zarf spec, offline Cosign/SLSA/SBOM verifier, **provider-backed AWS Design-Partner Terraform** (`deploy/terraform/design_partner_aws_vpc/`: VPC PrivateLink + KMS + Multi-AZ RDS + Redis + EKS + `g6.xlarge` L4 GPU pool) | Execute `terraform apply` against customer AWS account; sign built OCI images via KMS Cosign |
| **3** | **Legacy Data Ingestor** | `services/legacy_ingestor/` | Binary `CP037`/`CP500`/`CP1140` EBCDIC + signed `COMP-3` BCD, z/OS `RECFM=VB` BDW/RDW + `OCCURS DEPENDING ON` + `REDEFINES`, ISO 20022 `pacs.008` XML, `pypdf` + automatic embedded-image `tesseract` OCR (`timeout=15s`), SHA-256 Merkle page delta sync | Connect customer batch S3/SFTP dropzone or mainframe extract scheduler |
| **4** | **Row-Level Secure RAG (+ V3 GraphRAG)** | `services/secure_rag_engine/` & `enterprise/` | Live PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` (`NOBYPASSRLS`), 8-hop recursive Zanzibar group CTE, MAC clearance & `ethical_wall_deny` barriers, RRF hybrid search, cross-encoder reranker, citation verifier, + **Enterprise V3 GraphRAG & calibrated abstention** | Enable `pgvector` HNSW index (`002_optional_pgvector_hnsw.sql`) & bind on-prem embedding endpoint |
| **5** | **MCP-to-ERP Bridge** | `services/mcp_erp_bridge/` | JSON-RPC 2.0 MCP server, SOAP 1.2 + WS-Security + `BAPIRET2` ACL (`HttpSOAPTransport`), WSDL 1.1-to-MCP compiler, AIMD concurrency limiter, mandatory `TESTRUN='X'` pre-flight, SQLite WAL idempotency outbox, reverse-BAPI Saga rollback | Point `AEGIS_SAP_SOAP_ENDPOINT_URL` at SAP NetWeaver `SOAMANAGER` QAS/PRD endpoint |
| **6** | **PII Unmasking Proxy** | `services/pii_unmasking_proxy/` | Sync & non-blocking SSE `/v1/chat/completions` proxy, **bijective pre/post-flight 6-round Feistel Luhn FPE** (sync & split-chunk SSE), `O(L + Z)` Aho-Corasick matcher, HKDF AES-256-GCM session vault, allowlisted `tool_calls` rehydration, URL/spaced/Base64 exfiltration firewall | Inject KMS-wrapped 256-bit `master_kek` & upstream enterprise/local LLM endpoint |
| **7** | **Async Approval Gate** | `services/temporal_approval_gate/` | `temporalio` workflow/signal definitions (`AESGCMPayloadCodec`), SQLite WAL state + persistent FIDO2 passkey registry (`durable_approver_passkeys`), M-of-N quorum, Four-Eyes SoD, W3C WebAuthn ES256 `UV=1` step-up, Slack HMAC-SHA256 webhook, SAP `STATE_ETAG` anti-TOCTOU check | Connect production Temporal Server cluster & register Slack App interactivity URL |
| **8** | **Edge Quantized Triage** | `services/edge_triage_router/` | `VLLMGuidedJSONClassifierAdapter` (`CircuitBreaker` + jitter retry), calibrated Shannon-entropy conformal cascade, `O(log V)` bounded-load consistent hash ring, Multi-LoRA adapter map, `85%/95%/100%` WFQ KV-cache priority lanes (fail-closed `503`) | Stage `Qwen2.5-8B-Instruct-AWQ` weights onto read-only PVC mounted by `vllm-awq-enclave` |
| **9** | **FinOps & ROI Telemetry** | `services/finops_telemetry/` | JWT-authenticated & tenant-isolated `/v1/finops/*` API, uncached/cached/reasoning/retry/GPU-amortized cost engine, atomic 80% step-down / 100% hard-stop budget governor, Welford Z-score detector, rework-penalized ROI, FOCUS 1.0 export, bounded OTel ring + OTLP HTTP JSON export | Point `AEGIS_OTLP_HTTP_ENDPOINT` at OpenTelemetry Collector / ClickHouse sink |
| **10** | **Shadow Replay Harness** | `services/shadow_replay_harness/` | 500-ticket `world_state_at_t0` shadow evaluation (`0` live ERP writes), 300-resample Paired Bootstrap `CI99` lower bound, zero-defect slice gates, fault-localization taxonomy, red-team injection checks, `DarkTrafficShadowMirror` | Export & PII-scrub historical customer support tickets into `HistoricalSupportTicket` JSONL |
| **11** | **Architecture Scoper** | `services/arch_scoper/` | Constraint conflict solver, Branch-and-Bound GPU SKU optimizer (`L4`/`L40S`/`H100`), NIST OSCAL 1.1.2 SSP JSON, EU AI Act conformity dossier, GitOps `values-customer.yaml` generator, validated Mermaid diagram, Monte Carlo schedule simulator | Feed customer discovery parameters during initial 4-week PoV scoping |
| **12** | **Admin Control Plane (+ V3 Runbooks)** | `services/admin_control_plane/`, `apps/admin_portal/` & `enterprise/` | SQLite WAL-persisted prompt registry, shadow-gated promotion, progressive canary (`1%..100%`) with auto-rollback, Two-Person KMS secret rotation, SCIM 2.0 Group sync, zero-plaintext Policy Explain, JWS WORM export, TypeScript 6.0 SDK, + **Enterprise V3 Automated Runbooks** | Bind S3 Object Lock (`COMPLIANCE`) bucket for WORM SIEM bundles |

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
