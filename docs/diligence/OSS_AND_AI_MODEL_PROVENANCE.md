# Aegis Enterprise AI — Open-Source Software, AI Model Provenance & Key-Custody Transfer Ledger

> **Diligence Cross-Reference:** Directly addresses **PE Technical Due Diligence Assessment Section 2** (*"AI serving: actual model and license inventory, provenance, weights transfer rights, quantization, distillation restrictions"*), **Section 8** (*"Commercial and licensing risk: entitlement signing-key ownership, key custody, customer migration, key compromise"*), **Section 9** (*"Open-source and dependency risk: lock verification, copyleft, container base-image licenses, AI/ML model licenses, Terraform provider terms"*), and **Immediate Diligence Requests #2, #8 & #11**.
>
> **Scope & Honesty Qualification (`RULE[user_global]`):**
> - Every software package count and SPDX license classification below is reproducibly generated from `requirements.lock` and `apps/admin_portal/package-lock.json` via `scripts/generate_sbom_and_license_report.py` and committed to `sbom/aegis-cyclonedx-1.5.sbom.json` and `sbom/license-compliance-report.json`.
> - Executed founder/contributor Proprietary Information and Inventions Agreements (PIIAs) and physical HSM key-destruction certificates at deal closing are classified as **`Off-Repo VDR Deliverables (Required at Deal Confirmatory Stage)`**.

---

## 1. Open-Source Software (OSS) Policy & SBOM Compliance Summary

### 1.1 Automated CycloneDX 1.5 SBOM & Copyleft Gate
Aegis enforces a deterministic, zero-copyleft-contamination dependency gate (`scripts/generate_sbom_and_license_report.py --check`, verified on every run by `tests/unit/test_supply_chain_and_governance_unit.py`):

- **Machine-Readable SBOM:** [`sbom/aegis-cyclonedx-1.5.sbom.json`](../../sbom/aegis-cyclonedx-1.5.sbom.json) (`CycloneDX 1.5`, `purl` identifiers for every locked PyPI and npm package).
- **Machine-Readable License Audit:** [`sbom/license-compliance-report.json`](../../sbom/license-compliance-report.json).

| Dependency Category (`sbom/license-compliance-report.json`) | Locked Package Count | Permitted SPDX Identifiers | Contamination Risk to `enterprise/` |
| :--- | :---: | :--- | :--- |
| **`PERMISSIVE_APPROVED`** | **`46`** (`45` PyPI + `1` npm `typescript@6.0.3`) | `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `PSF-2.0`, `0BSD`, `Zlib` | **None** — Permissive commercial redistribution & proprietary linking expressly permitted (`NOTICE` preserved in `deploy/docker/Dockerfile`). |
| **`WEAK_COPYLEFT_DYNAMIC_LINK_SAFE`** | **`4`** (`certifi@2026.1.4` [`MPL-2.0`], `pathspec@1.1.1` [`MPL-2.0`, dev-only], `psycopg@3.3.9` [`LGPL-3.0-only`], `psycopg-binary@3.3.9` [`LGPL-3.0-only`]) | `MPL-2.0` (file-level copyleft), `LGPL-3.0-only` (dynamic runtime import) | **None** — Imported dynamically at runtime via standard Python `import` from unmodified upstream PyPI wheels (`linking_mode: "dynamic_import_unmodified"`). Zero `MPL`/`LGPL` source files are modified or statically compiled into `enterprise/`. |
| **`STRONG_NETWORK_COPYLEFT_FORBIDDEN`** | **`0`** | *Blocked:* `AGPL-*`, `GPL-2.0-only`, `GPL-3.0-only`, `SSPL-*`, `BUSL-*`, `EUPL-*`, `CPAL-*`, `OSL-*` | **Hard CI Failure (`PermissionError`)** if any future dependency introduces strong/network copyleft. |
| **`UNKNOWN_UNAPPROVED`** | **`0`** | *Blocked:* Unlicensed or ambiguous metadata | **Hard CI Failure** until reviewed and classified. |

### 1.2 Container Base Image, Infrastructure & IaC Provider Licensing

| Stack Layer | Artifact / Upstream Component | License / Terms | Commercial & Air-Gap Redistribution Assessment |
| :--- | :--- | :--- | :--- |
| **Container Base Image** | `python:3.13-slim-bookworm` (`deploy/docker/Dockerfile`) | **PSF-2.0** (CPython) + **Debian 12 Bookworm DFSG** | Standard enterprise container base (`UID 65532`). OS utilities exist as unmodified Debian system packages in separate filesystem layers (`mere aggregation`); zero linking into Python application code. |
| **Embedded OCR Binary** | `tesseract-ocr` (`apt` package in `Dockerfile` & `pdf_layout_ocr.py`) | **Apache-2.0** | Invoked strictly as a timeout-bounded out-of-process CLI subprocess (`run_tesseract_ocr`); `Apache-2.0` permits unrestricted commercial & air-gapped bundling. |
| **Relational & Vector DB** | PostgreSQL `16–18` + `pgvector` (`002_optional_pgvector_hnsw.sql`) | **PostgreSQL License** *(MIT/BSD-style permissive)* | Zero copyleft or commercial hosting restrictions across RDS, Azure Flexible Server, Cloud SQL, or Zarf self-hosted bundles. |
| **Revocation & Nonce Cache** | `redis-py==7.1.0` client + Redis / **Valkey** wire protocol | Client: **MIT**<br>Server: **BSD-3-Clause** (`Redis <= 7.2` & **`Valkey 8.x`**) / `RSALv2`/`SSPLv1` (`Redis >= 7.4`) | **Important PE Diligence Note:** Aegis Python code embeds only `redis-py` (**MIT**). Production cloud enclaves bind customer-provisioned managed services (`AWS ElastiCache 7.1`, `Azure Managed Redis`, `GCP Memorystore`). For air-gapped Zarf or customer-managed Kubernetes bundles where `RSALv2`/`SSPLv1` (`redis:7.4-alpine`) is disallowed by buyer OSS policy, Aegis is 100% wire-compatible with **Linux Foundation `valkey/valkey:8.0-alpine` (`BSD-3-Clause`)** as a zero-code-change drop-in image replacement. |
| **Durable Workflow Engine** | `temporalio==1.21.1` SDK + Temporal Server (`docker-compose.interop.yml`) | **MIT License** | Both the Python SDK and upstream Temporal Server are pure **MIT**, permitting unrestricted commercial self-hosting. |
| **Identity Interop Container** | Keycloak `26.x` (`deploy/docker-compose.interop.yml` test stack only) | **Apache-2.0** | Used strictly as an external OIDC/SAML/SCIM wire-protocol test fixture; never bundled into Aegis runtime images. |
| **IaC Provisioners & Providers** | Terraform CLI (`>= 1.6`) + `hashicorp/{aws,azurerm,google}` | Providers: **MPL-2.0**<br>CLI: **BUSL-1.1** *(or **OpenTofu `MPL-2.0`**)* | HCL modules in `deploy/terraform/*` are 100% first-party Apache-2.0 text files. Executing Terraform CLI to provision internal or single-tenant customer infrastructure is expressly permitted under HashiCorp's BUSL use grant (not a competing hosted IaC product), and all 5 Terraform roots also validate cleanly under **OpenTofu (`MPL-2.0`)**. |
| **GPU Inference Runtimes** *(Opt-In)* | `vllm/vllm-openai` (`Apache-2.0`), `llama.cpp` (`MIT`), Triton (`BSD-3-Clause`) | **Apache-2.0 / MIT / BSD-3-Clause** *(CUDA runtime under NVIDIA EULA)* | Inference servers run as separate network-isolated pods (`vllm-gpu-deployment.yaml`) invoked over HTTP JSON; NVIDIA CUDA container libraries execute on customer-licensed cloud/on-prem GPU hardware. |

---

## 2. AI Model Provenance & Commercial Rights Matrix

### 2.1 Zero Bundled Model Weights Invariant
Aegis **bundles zero neural-network weight files** (`.safetensors`, `.bin`, `.pt`, `.gguf`, `.onnx`) in Git or inside `prod-runtime` / `demo-twin` Docker images (`HF_HUB_OFFLINE=1` enforced in `deploy/docker/Dockerfile` and `.github/workflows/ci.yml`). Customers stage approved model weights onto dedicated read-only PVCs (`gpuInference.weightsStorageGi` in `deploy/helm/aegis/values.yaml`) from verified upstream digests.

### 2.2 Supported AI Model License & Commercial Use Audit

| Model Role in Aegis | Default / Reference Model Identifier | Upstream Author & License | Commercial Use, Quantization & Air-Gap Rights | Distillation / Output / Threshold Restrictions |
| :--- | :--- | :--- | :--- | :--- |
| **Edge Sensitivity Triage & On-Prem Fallback (`edge_triage_router`)** | **`Qwen/Qwen2.5-7B-Instruct`** *(and AWQ/GGUF derivatives `Qwen2.5-1.5B` / `7B` / `14B` / `32B`)* | Alibaba Cloud Qwen — **Apache License 2.0** | **Unrestricted Commercial Use:** Full rights to quantize (`AWQ`, `FP8`, `Q4_K_M` GGUF), attach Multi-LoRA adapters, and deploy inside disconnected commercial enclaves. | **Zero MAU cap & zero output restrictions** on Apache-2.0 checkpoints (`0.5B`, `1.5B`, `7B`, `14B`, `32B`).<br>*(Guardrail: Note that `Qwen2.5-3B` and `Qwen2.5-72B` use the custom Qwen License; if `Qwen2.5-8B` / `Qwen3-8B` or `7B` is staged, verify exact HuggingFace repo `LICENSE == Apache-2.0` before air-gap packaging!)* |
| **Alternative Open-Weight Generalist (`vLLM` / `TensorRT-LLM`)** | **`mistralai/Mistral-7B-Instruct-v0.3`** | Mistral AI — **Apache License 2.0** | **Unrestricted Commercial Use:** Full rights to quantize, fine-tune, and self-host in air-gapped commercial enclaves. | **None** beyond standard Apache-2.0 `LICENSE`/`NOTICE` retention. |
| **Dense Retrieval Embeddings & Cross-Encoder Reranking (`secure_rag_engine`)** | **`BAAI/bge-large-en-v1.5`** & **`BAAI/bge-reranker-v2-m3`** *(or `bge-reranker-large`)* | Beijing Academy of AI (BAAI) — **MIT License** / **Apache-2.0** (`v2-m3`) | **Unrestricted Commercial Use:** Permissive self-hosting on CPU or GPU with zero per-document royalty. | **None.** |
| **Default Zero-GPU In-Repo Classifiers & Rerankers** | `DeterministicOnPremClassifierAdapter`, `LocalCrossEncoderReranker`, `EnhancedHeuristicPHIAndNERAdapter` | Aegis First-Party Code — **Apache License 2.0** | **100% First-Party Deterministic Algorithms:** Zero external weights, zero third-party model terms. | **None.** |
| **Conditional Community-Licensed Weights** *(Customer Opt-In Only)* | `meta-llama/Llama-3.1-8B-Instruct` · `google/gemma-2-9b-it` | **Llama 3.1 Community License** · **Gemma Terms of Use** | **Not Defaulted by Aegis.** Require explicit customer legal sign-off before staging onto customer PVCs. | **Llama:** `700M` MAU affiliate cap, mandatory `"Built with Llama"` notice & `Llama 3.1` model-name prefix.<br>**Gemma:** Custom Google Prohibited Use Policy (non-OSI license). |
| **Frontier Cloud APIs** *(Hybrid Non-Airgap Mode Only)* | `gpt-5-enterprise` / `gpt-4o` (OpenAI / Azure) · `claude-4-sonnet` (Anthropic / Bedrock / Vertex) | **Customer BYOK Enterprise API Terms** | Accessed strictly using Customer's own enterprise API credentials after PII masking (`DeterministicPIIProxy`). | Governed by Customer's zero-data-retention enterprise agreement; Aegis never resells frontier tokens or cross-trains open models on frontier outputs. |

---

## 3. M&A Entitlement Signing-Key Custody, Rotation & Escrow Transfer Protocol

PE Report Sections 8, 12, and 13 (`Immediate Diligence Request #11`) require a concrete cryptographic transfer protocol for the `aegis-entitlement+jwt` licensing root so an acquiring entity assumes 100% sovereign control at closing **without** trusting Seller-retained private keys post-close and **without** breaking active customer enclaves.

### 3.1 Cryptographic Architecture (`packages/aegis_core/edition.py` & `crypto.py`)
- Commercial features (`graph_rag`, `automated_runbooks`) verify offline `aegis-entitlement+jwt` tokens signed with ECDSA `P-256` (`ES256`, or `RS256`) and keyed by deterministic RFC 7638 SHA-256 JWK thumbprint `kid`.
- `SigningKeyRing` (`packages/aegis_core/crypto.py`) natively maintains a multi-key verification set (`max_retained_keys = 3`) so newly minted tokens use `active_key` (`K_buyer`) while unexpired prior tokens (`K_seller`) continue verifying offline until `exp`.

### 3.2 Five-Step Zero-Downtime M&A Key Handover Runbook

```mermaid
sequenceDiagram
    participant Seller as Seller (Pre-Close Custody)
    participant Escrow as Deal VDR / Escrow Agent
    participant Buyer as Buyer KMS / FIPS 140-3 HSM
    participant Repo as Aegis Release (SigningKeyRing)
    participant Cust as Active Customer Enclaves (Air-Gapped)

    Seller->>Escrow: 1. Deposit K_seller inventory + active entitlement JTI/exp ledger
    Buyer->>Buyer: 2. Generate fresh ES256 keypair K_buyer INSIDE Buyer HSM/KMS (Seller never sees K_buyer_priv)
    Buyer->>Repo: 3. Publish public JWK set [K_buyer_pub (active), K_seller_pub (grace)]
    Repo->>Cust: 4. Standard minor upgrade carries dual-JWK ring; existing K_seller JWTs remain valid until exp
    Seller->>Escrow: 5. Execute notarized K_seller_priv Destruction Certificate at Closing; Buyer mints all renewals with K_buyer
```

1. **Step 1 — Pre-Closing Entitlement Ledger & Key Audit (`Confirmatory Diligence`):**
   - Seller delivers a signed schedule in VDR Folder `04_IP_and_Key_Custody` enumerating: (a) the RFC 7638 `kid` thumbprint and public PEM of every `licensing.aegis-ai.io` key ever generated, and (b) every issued commercial `aegis-entitlement+jwt` (`jti`, `tenant_id`, `features`, `max_nodes`, `iat`, `exp`). *(Note: Today, `0` commercial production entitlement JWTs have been issued externally, making initial cutover instantaneous.)*
2. **Step 2 — Buyer Sovereign HSM/KMS Key Ceremony (Zero Private-Key Exposure):**
   - Rather than copying a raw `.pem` file over email/VDR—which leaves residual compromise risk—**Buyer generates a brand-new non-exportable ECDSA P-256 (`ES256`) signing keypair (`K_buyer`) directly inside Buyer's own AWS KMS / Azure Managed HSM / GCP Cloud HSM** prior to closing. Seller never possesses or accesses `K_buyer` private material.
3. **Step 3 — Dual-Key Grace Publication (`SigningKeyRing`):**
   - Buyer exports `K_buyer` public JWK (`kty="EC"`, `crv="P-256"`, `kid=compute_jwk_thumbprint(...)`) and registers `[K_buyer_pub, K_seller_pub]` in the release public JWKS configuration (`SigningKeyRing(max_retained_keys=3)`).
   - Any active customer running an existing `aegis-entitlement+jwt` signed by `K_seller` experiences **zero interruption** across air-gapped upgrades until their natural renewal date.
4. **Step 4 — Closing Cutover & Seller Key Destruction Certificate:**
   - At transaction closing, all new Order Forms and subscription renewals are minted exclusively via Buyer's KMS signing pipeline (`K_buyer`).
   - Seller cryptographically zeroizes `K_seller_priv` (or transfers physical YubiHSM2 hardware tokens + factory-resets backup shares) and delivers an officer-signed **Certificate of Key Destruction & Non-Retention** as a closing deliverable.
5. **Step 5 — Post-Renewal Grace Sunset (`T + 365 Days`):**
   - Once the final pre-closing `aegis-entitlement+jwt` passes its `exp` timestamp (or all customers receive renewed `K_buyer` tokens during the 100-day integration plan), `K_seller_pub` is removed from the verification JWKS, completing total cryptographic separation.
