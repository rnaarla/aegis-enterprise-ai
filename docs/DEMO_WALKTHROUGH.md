# Aegis Enterprise AI — Guided Buyer & Operating-Partner Walkthrough

This guide provides a concise, zero-hype walkthrough for Private Equity diligence teams, strategic acquirers, and operating-partner / technical services leaders evaluating **Aegis Enterprise AI**.

---

## 1. 2-Minute Executive Positioning

Aegis Enterprise AI is an open-core Zero-Trust control plane and 12-module hexagonal runtime designed for regulated enterprise AI workloads. Depending on buyer mandate, the codebase supports three commercial operating models:

| Deployment Thesis | Buyer / Operator Fit | Core Technical Leverage in Repository |
| :--- | :--- | :--- |
| **1. Standalone Regulated AI Control Plane** | Software buyers commercializing a customer-hosted AI security, governance, and orchestration plane (`Apache-2.0` core + `Enterprise Edition` V3 license). | Sender-constrained agent delegation (`RFC 8693` + `DPoP` + `mTLS`), PostgreSQL `FORCE ROW LEVEL SECURITY` (`NOBYPASSRLS`) + Zanzibar ReBAC, bijective Feistel PII tokenization, `WebAuthn FIDO2` human quorum gates, and hash-chained WORM audit logs. |
| **2. Strategic M&A Bolt-On Layer** | Vertical SaaS, ERP automation, or data-platform owners embedding enterprise identity, ethical-wall isolation, and release gating into an existing product portfolio. | Strict inward-only hexagonal ports (`packages/aegis_core/ports.py`) verified by AST fitness gates (`tests/unit/test_architectural_boundaries.py`); any individual module (e.g., PII Proxy, Secure RAG, or Shadow Replay) embeds without pulling in sibling services. |
| **3. Repeatable Services & Portfolio Accelerator** | PE Operating Partners and advisory / SI practices standardizing AI readiness, security review, and 4-week pilot delivery across portfolio companies. | Built-in `arch_scoper` (`StakeholderDiscoverySession`, 4-week pilot SOW, GPU SKU sizing, OSCAL 1.1.2 SSP draft), AWS/Azure Gov Terraform roots, 4-profile Helm + Zarf packaging, and the deterministic **Meridian Global Financial** digital twin. |

---

## 2. One-Click Launch Options & State Reset

All launch paths expose the browser walkthrough at `/ui` and liveness probe at `/healthz` with **zero required external API keys or `.env` files**.

### Option A: Local Zero-Docker Launcher (`make demo`)
Fastest path on macOS or Linux with an existing `.venv`:

```bash
# Optional 2-second CI / pre-call readiness check (prints JSON summary and exits 0)
make demo-check

# Start interactive walkthrough at http://127.0.0.1:8080/ui
make demo
```

* **Storage auto-detection:** If local PostgreSQL server binaries (`initdb`, `pg_ctl`, `createdb`) are installed, `scripts/start_demo.py` automatically provisions an isolated Unix-socket PostgreSQL cluster with `001_rls_schema.sql` (`FORCE ROW LEVEL SECURITY`). If PostgreSQL binaries are absent (or `--no-ephemeral-pg` is passed), the launcher prints an explicit banner disclosure and runs in deterministic **In-Memory Fallback** mode.

### Option B: Full-Stack Docker Compose (`make demo-docker`)
Recommended when demonstrating live container isolation, `pgvector` kernel `FORCE RLS` under a non-superuser role, and Redis revocation without local Python/PostgreSQL tooling:

```bash
# Boots pgvector PG17 (aegis_service_user NOBYPASSRLS) + Redis 7.4 + rootless demo-workbench (UID 65532)
make demo-docker

# Open http://127.0.0.1:8080/ui
# Tear down containers and volumes when finished:
make demo-docker-down
```

### Option C: GitHub Codespaces / VS Code Dev Container (1-Click Browser IDE)
Launch directly in a cloud container pre-configured with Python 3.13, PostgreSQL, `tesseract-ocr`, and `requirements.lock` via [`.devcontainer/devcontainer.json`](../.devcontainer/devcontainer.json):

* **Quickstart URL:** `https://codespaces.new/rnaarla/aegis-enterprise-ai?quickstart=1`
* Once the container finishes `postCreateCommand`, run `make demo` in the integrated terminal; port `8080` (`Aegis Buyer Walkthrough (/ui)`) auto-forwards and opens in your browser.

### Option D: Cloud PaaS Blueprints (Render & Railway)
For sharing a zero-install URL with non-technical stakeholders before a call:

* **Render Blueprint ([`render.yaml`](../render.yaml)):** Deploys `aegis-buyer-demo` from the final `demo-twin` stage of [`deploy/docker/Dockerfile`](../deploy/docker/Dockerfile) (`healthCheckPath: /healthz`, dynamic `$PORT` binding).
* **Railway Blueprint ([`railway.json`](../railway.json)):** Builds `deploy/docker/Dockerfile` (`demo-twin` stage) with `/healthz` health checks and `ON_FAILURE` restart policy.
* *Note:* Single-container PaaS deployments run in disclosed **In-Memory Fallback** mode unless managed `AEGIS_POSTGRES_DSN` and `AEGIS_REDIS_URL` environment variables are attached.

### Resetting Demo State Between Back-to-Back Sessions
To restore pristine Meridian Global Financial seed state, clear SCIM/JTI revocations, and reset audit/FinOps counters in `< 1s`:

* **In Browser:** Click **Reset Demo State** in the top navigation bar of `/ui`.
* **Via CLI:**
  ```bash
  curl -sS -X POST http://127.0.0.1:8080/v1/demo/reset | python3 -m json.tool
  ```

---

## 3. The 8–10 Minute Presenter Script (Steps 1 -> 6)

Use this structured timeline to keep executive walkthroughs crisp, verifiable, and grounded in live execution rather than slideware.

| Time | Walkthrough Step | Live Action in `/ui` | PE Investment Team Lens | Operating Partner / Services Lens |
| :--- | :--- | :--- | :--- | :--- |
| **0:00–1:30** | **Step 1: Executive Thesis & Runtime Posture** | Open `/ui`. Point out the live runtime badge (`PostgreSQL FORCE RLS` vs `In-Memory Fallback`), open-core tier indicator, and empirical microbenchmark baseline. | Highlights clean `Apache-2.0` vs `Enterprise Edition` (`enterprise/`) IP separation enforced by static AST tests, plus reproducible sub-25ms local RLS latency. | Establishes immediate technical credibility with portfolio CISOs by showing transparent live-vs-simulated posture upfront. |
| **1:30–3:00** | **Step 2: Delegated Identity & Ethical-Wall RAG** *(Modules 1 & 4)* | Exchange a Meridian persona token (`RFC 8693` + `DPoP`, `<= 300s` TTL). Run an authorized M&A query vs an ethical-wall-blocked (`Project Chronos`) query; toggle V3 `GraphRAG` / calibrated abstention. | Demonstrates defense-in-depth moat: access control is enforced inside the PostgreSQL kernel (`AS PERMISSIVE` + `AS RESTRICTIVE` RLS under `NOBYPASSRLS`) and licenses V3 `GraphRAG` offline. | Solves the #1 enterprise pilot blocker ("copilots leaking M&A / board / HR folders") without custom per-app filter glue. |
| **3:00–4:30** | **Step 3: PII Vault & Legacy Mainframe Ingest** *(Modules 3 & 6)* | Submit text containing PAN/SSN values through the PII Unmasking Proxy (`0` plaintext PII bytes upstream) and inspect `CP037` `COMP-3` COBOL + ISO 20022 `pacs.008` normalization. | Shows deterministic, model-agnostic privacy controls (`O(L + Z)` Aho-Corasick + bijective Luhn/SSN Feistel FPE) that work across frontier cloud or local open-weight models. | Unlocks brownfield banking, insurance, and healthcare engagements where mainframe EBCDIC batches and strict PII/PHI residency stall AI projects. |
| **4:30–6:00** | **Step 4: Governed ERP Action & Human Quorum Gate** *(Modules 5 & 7)* | Trigger an SAP purchase-order action: show automatic refusal on blocked vendor `0000999999`, then execute Four-Eyes `SoD` + `WebAuthn FIDO2` (`UV=1`) step-up approval with `STATE_ETAG` check. | Proves Aegis governs **write-path agentic actions** (SOAP/OpenAPI/Oracle ERP mutations with idempotency outbox + saga compensation), not just read-only chat. | Gives operations leaders a concrete pattern to automate AP, procurement, and service-desk workflows while keeping CFO sign-off controls intact. |
| **6:00–7:30** | **Step 5: Shadow Replay, FinOps & Day-2 Audit** *(Modules 8, 9, 10 & 12)* | Run the 500-ticket `t_0` Shadow Replay (`Bootstrap CI99`), inspect FinOps budget step-down (80%) / hard-stop (100%), trigger SCIM user revocation, and verify the SHA-256 audit chain. | Demonstrates enterprise stickiness: prompt/model upgrades, cost ceilings (`FOCUS 1.0`), instant JTI kill-switches, and tamper-evident audit exports live in one control plane. | Provides a repeatable Day-2 Managed AI Operations offering (weekly chaos GameDays, shadow-gated prompt promotion, department chargeback). |
| **7:30–9:30** | **Step 6: Scoping SOW, Economics & Cutover Plan** *(Modules 2 & 11)* | Run `arch_scoper` discovery to generate a 4-week pilot SOW, GPU SKU plan, and OSCAL 1.1.2 SSP draft; review illustrative scenario economics and the customer-VPC cutover checklist. | Connects technical architecture to GTM velocity (compressed PoV scoping) and transparent unit-economic levers (conformal local-GPU cascade vs frontier API spend). | Hands delivery teams an immediate Week-0 workshop output: architecture diagram, compliance control mapping, and concrete customer-VPC cutover tasks. |

---

## 4. Honest Boundary Disclosure Table

Every capability in Aegis falls into one of four explicit categories. Presenters and diligence reviewers should reference this table directly during technical Q&A:

| Boundary Category | What Is Included & Verified Today | Verification / Location |
| :--- | :--- | :--- |
| **1. Executes For Real In-Repo** *(Apache-2.0 Core)* | • `RFC 8693` token exchange (`<= 300s`), `ES256` `DPoP` proof & replay verification, `RFC 8705` mTLS thumbprint binding, W3C XML-DSig (`exc-c14n`) SAML 2.0 SP, SCIM 2.0 CRUD<br>• Live PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` (`NOBYPASSRLS`) + 8-hop recursive Zanzibar CTE (when PostgreSQL is active in `make demo` or `make demo-docker`)<br>• `O(L + Z)` Aho-Corasick scanner, bijective Feistel FPE (Luhn PAN + SSN), AES-256-GCM envelope PII vault<br>• Binary `CP037`/`CP1140` EBCDIC `COMP-3` + `RECFM=VB` parser, `Decimal('0.00')` control-total gate, ISO 20022 `pacs.008`, `pypdf` + `tesseract` OCR<br>• JSON-RPC 2.0 MCP server, SOAP 1.2 + OpenAPI 3.x compiler, AIMD limiter, SQLite WAL outbox<br>• `temporalio` workflow/signal definitions, Four-Eyes `SoD`, W3C `WebAuthn` `ES256` signature verification<br>• 500-ticket `t_0` shadow replay + Paired Bootstrap `CI99`, `FOCUS 1.0` FinOps budget governor, SHA-256 hash-chained audit ledger, 4 Helm profiles, Zarf spec, and 3 Terraform roots | `packages/aegis_core/`, `services/*`, `deploy/`, `make verify-all` |
| **2. Simulated by Meridian Digital Twin** *(`AEGIS_DEMO_TWIN_ENABLED=true`)* | • `MeridianIdentityProvider` (seeded test OIDC/SAML personas, clearances, and agent manifests in place of corporate Okta/Entra)<br>• `LegacySAPSoapTwin` (deterministic in-process SOAP 1.2 `BAPI_PO_CREATE1` responder in place of live SAP NetWeaver)<br>• Seeded Meridian M&A / procurement corpus and 500 historical support tickets<br>• `_DemoEchoChatBackend` (deterministic offline completion responder when `AEGIS_VLLM_BASE_URL` is unset)<br>• `_DemoInMemoryRetrievalStore` (used **only** when PostgreSQL is unavailable or `--no-ephemeral-pg` is set; disclosed in UI and CLI banner) | `enterprise_twin/`, `services/runtime_host/` |
| **3. Requires Customer Environment Integration** *(`AEGIS_DEMO_TWIN_ENABLED=false`)* | • Corporate OIDC JWKS / SAML 2.0 IdP federation (`Okta`, `Microsoft Entra ID`, `Ping`) and SPIRE X.509 workload SVIDs<br>• Provisioning customer AWS/Azure private VPC (`terraform apply`), RDS Multi-AZ PostgreSQL, ElastiCache Redis TLS, and AWS KMS keys<br>• Hosting physical GPU nodes (`g6.xlarge` / `L4` / `A100`) and staging `vLLM` (`AWQ`), `TensorRT-LLM`, or `GGUF` weights on read-only PVCs<br>• Network bindings to live customer SAP SOAP, Oracle REST, mainframe DB2/SFTP landing zones, production Temporal cluster, Slack/Teams webhooks, OTel Collector, and S3 Object Lock (`COMPLIANCE`) bucket | `deploy/terraform/`, `deploy/helm/aegis/values-design-partner.yaml`, `make verify-design-partner` |
| **4. Requires Offline `Enterprise Edition` License** *(`enterprise/`)* | • **`aegis_enterprise.graph_rag`:** RLS-pruned multi-hop entity-relationship GraphRAG (`<= 4` hops) + calibrated relevance-floor RAG abstention<br>• **`aegis_enterprise.automated_runbooks`:** Cryptographically audited Day-2 SRE runbooks (zero-downtime key rollover verification, compromised-agent quarantine, live VPC GameDay probes)<br>• Unlocked offline via ES256-signed `aegis-entitlement+jwt` (`packages/aegis_core/edition.py`) with zero external license phone-home | `enterprise/LICENSE.ENTERPRISE`, `enterprise/aegis_enterprise/` |

### Mandatory Compliance & Commercial Modeling Disclaimers

> [!IMPORTANT]
> 1. **Engineering Controls, Not Third-Party Certifications:** In-repository policy gates, cryptographic audit chains, and generated OSCAL 1.1.2 / EU AI Act artifacts provide technical controls and compliance documentation scaffolds only. This repository is **not** an audited SOC 2 Type II, ISO/IEC 27001, HIPAA, PCI-DSS, or FedRAMP certified system; formal authorization requires an independent accredited assessor evaluating a deployed customer environment.
> 2. **Illustrative User-Entered Commercial Assumptions:** Any ARR, gross margin, token-savings, payback period, or services-scoping figures computed in the commercial scenario planner or `arch_scoper` outputs are **illustrative sensitivity calculations based strictly on user-entered assumptions**—not historical financial results, audited customer ROI, or forward-looking revenue guarantees.
