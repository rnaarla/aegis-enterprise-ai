# Aegis Enterprise AI — Data Classification Inventory, Key Custody & Retention Policy

> **Diligence Cross-Reference:** Directly addresses **PE Technical Due Diligence Assessment Section 2** (*"PII and privacy: key ownership, derivation/rotation, deterministic vs. randomized tokenization, collision/re-identification risks, PII inventory, deletion/retention, residency, subprocessors, AI model retention"*), **Section 7** (*"Log retention"*), and **Section 12** (*"No data inventory, No key-management evidence, No audit of AI training use"*).
>
> **Scope & Honesty Qualification (`RULE[user_global]`):**
> - Every table, Redis key namespace, SQLite WAL store, KMS policy, and cryptographic algorithm documented below is verified directly against repository source code (`packages/`, `services/`, `deploy/`).
> - Because Aegis deploys as **single-tenant software inside the customer's own cloud account (`AWS` / `Azure` / `GCP`) or air-gapped datacenter**, the Licensor holds **zero customer production data, zero customer KMS keys, and zero SaaS data-plane subprocessors**. Executed customer Data Processing Addenda (DPAs) and HIPAA Business Associate Agreements (BAAs) for professional-services engagements are classified as **`Off-Repo VDR Deliverables (Required at Deal Confirmatory Stage)`**.

---

## 1. Complete Data Classification & Persistence Inventory

Aegis classifies all runtime data into four sensitivity tiers:
- **Tier 1 (`CRITICAL_SECRET`):** Cryptographic signing keys, KMS KEKs/DEKs, connector credentials, FIDO2 public keys.
- **Tier 2 (`REGULATED_CUSTOMER_MNPI_PII`):** Enterprise documents (`rag_chunks`), raw user prompts (in-memory only pre-masking), encrypted PII session surrogates (`L1` RAM + `L2` Redis ciphertext), ERP purchase-order payloads.
- **Tier 3 (`PSEUDONYMOUS_GOVERNANCE_AUDIT`):** Append-only `audit_ledger`, Zanzibar `rebac_tuples`, JTI revocations, FinOps token/cost records (contain opaque IdP `sub` IDs and `<TYPE_NNN>` tags — **zero raw PII**).
- **Tier 4 (`OPERATIONAL_TELEMETRY`):** OpenMetrics counters/histograms, `emit_structured_sre_log` JSON lines, system prompt templates.

### Storage-by-Storage Data Inventory

| Backing Store & Schema Location | Logical Table / Key Pattern | Sensitivity Tier | Exact Data Elements Stored | Encryption & Access Guardrail | Default TTL / Retention & Deletion Mechanism |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **PostgreSQL 16–18** (`services/secure_rag_engine/sql/001_rls_schema.sql`) | `rag_chunks` | **Tier 2** (`MNPI` / Customer Corpus) | `chunk_id`, `document_id`, `tenant_id`, `title`, `source_uri`, `classification`, `clearance_required`, `content`, `embedding`, `search_tsv` | Customer KMS disk encryption + `rds.force_ssl=1` + **`ENABLE` & `FORCE ROW LEVEL SECURITY`** (`aegis_app_runtime` `NOBYPASSRLS`) | Retained per customer corpus lifecycle; `35`-day RDS PITR; erasable via `DELETE` + Merkle delta sync or KMS crypto-shredding |
| **PostgreSQL 16–18** (`001_rls_schema.sql`) | `rebac_tuples`, `rebac_group_hierarchy` | **Tier 3** (AuthZ Graph) | `tenant_id`, `object_id`, `relation` (`viewer`/`editor`/`owner`/`ethical_wall_deny`), `subject_type`, `subject_id`, `parent_group`, `child_id` | Customer KMS + `rds.force_ssl=1`; synchronized via SCIM 2.0 `/Users` & `/Groups` | Active while principal/document exists; purged immediately upon SCIM user/group deprovisioning |
| **PostgreSQL 16–18** (`001_rls_schema.sql` & `aegis_core/audit.py`) | `audit_ledger` | **Tier 3** (**Zero Raw PII** WORM Ledger) | `sequence_id`, `occurred_at_iso`, `tenant_id`, `event_type`, `human_subject` (opaque `sub`), `actor_id` (`spiffe://...`), `jti`, `decision`, `detail_json` (surrogate tags & counts only), `prev_hash`, `entry_hash` | Append-only triggers `trg_audit_ledger_no_update_delete` & `trg_audit_ledger_no_truncate` (`SQLSTATE 55000`) + KMS at rest | `365` days hot in RDS; archived **`2,555` days (`7` years)** to S3/Blob/GCS WORM (`SEC 17a-4` / `HIPAA`) |
| **Redis 7 TLS** (`services/sso_delegation_broker/revocation.py`) | `aegis:rev:{meta,jti,sub_idx,agent_idx,sub_block,agent_block}:*` | **Tier 3** (Token Kill-Switch) | Token `jti`, opaque `human_subject`, `agent_id`, `exp_epoch`, revocation reason string | TLS 1.2+ (`transit_encryption_mode="required"`), KMS at rest, `maxmemory-policy=noeviction` | Auto-evicted via Redis `SETEX` (`<= 300–600s` for `jti`/indexes, `3,600s` for `sub_block`, `86,400s` for `agent_block`) |
| **Redis 7 TLS** (`services/sso_delegation_broker/dpop_ssf.py`) | `aegis:dpop:jti:{jkt}:{jti}` | **Tier 4** (Anti-Replay Nonce) | Flag `"1"` keyed by RFC 7638 JWK thumbprint + single-use DPoP `jti` | Atomic `SET NX EX` over TLS | Auto-evicted at **`240` seconds** (`2 * max_clock_skew_seconds`) |
| **Redis 7 TLS + Pod L1 RAM** (`services/pii_unmasking_proxy/vault.py`) | `pii:tag:{sid}:{tag}`, `pii:hmac:{sid}:{mac}`, `pii:fpe:{sid}:{tok}`, `pii:fpe_index:{sid}`, `pii:cnt:*`, `pii:sur:*` | **Tier 2** (**Ciphertext Only in L2 Redis**) | Base64 `12`-byte nonce + `AES-256-GCM` ciphertext (`ct`) + keyed `HMAC-SHA256` lookup digest (`0` plaintext PII bytes in Redis) | `HKDF-SHA256` per-session DEK derived from KMS-wrapped `master_kek` + `AES-256-GCM` AAD (`session_id\|tag\|entity_type`) | Bounded L1 (`max_sessions=10,000`) + Redis `SETEX` hard auto-expiry at **`3,600` seconds (`1` hour)** |
| **SQLite WAL / Temporal Cluster** (`services/temporal_approval_gate/`) | `durable_approval_workflows`, `durable_approver_passkeys` | **Tier 2 / Tier 1** (ERP Approvals & FIDO2 PubKeys) | `workflow_id`, `vendor_id`, `amount_usd`, `snapshot_vendor_etag`, `payload_sha256`, W3C ES256 public key PEM (never private keys) | KMS-encrypted PVC (`PRAGMA synchronous=FULL`); Temporal payloads wrapped with client-side `AESGCMPayloadCodec` | Pending workflows time out at **`72` hours** (`temporal_defs.py`); completed WAL rows compacted after **`90` days** |
| **SQLite WAL** (`services/mcp_erp_bridge/wsdl_compiler.py`) | `mcp_idempotency_outbox` | **Tier 2** (ERP Outbox) | `idempotency_key`, `payload_fingerprint` (`SHA-256`), ERP `BAPIRET2`/REST response JSON | KMS-encrypted PVC (`PRAGMA synchronous=FULL`) | Retained **`7–30` days** to guarantee multi-day network retry idempotency |
| **SQLite WAL / ClickHouse OLAP** (`services/finops_telemetry/`) | `finops_budgets`, `finops_events`, `gen_ai_telemetry_events` | **Tier 3** (FinOps Metering) | `tenant_id`, `cost_center`, `model_id`, input/output token counts, USD spend, opaque `human_subject` | KMS-encrypted volume; authenticated `/v1/finops/*` tenant isolation | `13` months (`395` days) for annual `FOCUS 1.0` general-ledger chargeback reconciliation |
| **SQLite WAL & Memory** (`services/admin_control_plane/`) | `cp_prompts`, `cp_runtime_config`, `EnvelopeConnectorSecretStore` | **Tier 4 / Tier 1** | System prompt versions, numeric tenant guardrails, and `AES-256-GCM` encrypted connector secrets (`AAD = tenant_id\|connector_name`) | Two-Person Rule (`DualControlGovernanceRegistry`) + KMS `master_kek` | Retained for enclave lifecycle; superseded connector secrets overwritten in-memory upon rotation |
| **S3 / Azure Blob / GCS WORM** (`deploy/terraform/*/main.tf`) | `s3://<prefix>-worm-audit-ledger/*` | **Tier 3** (Regulatory WORM) | ES256 JWS-signed `worm-audit+jwt` JSON bundles of `audit_ledger` hashes (`export_signed_worm_audit_bundle`) | S3 Object Lock `COMPLIANCE` mode, `sse_algorithm="aws:kms"`, TLS-only bucket policy, explicit IAM `Deny` on `DeleteObject*` | **`2,555` days (`7` years)** immutable retention (`SEC Rule 17a-4`, `SOX`, `HIPAA`) |

---

## 2. Cryptographic Key Hierarchy, Derivation & Customer Custody

```mermaid
flowchart TD
    CMK["Customer Cloud KMS / HSM Root CMK (100% Customer Custody)<br/>AWS KMS (365d auto-rotate) · Azure Key Vault HSM · GCP Cloud KMS (90d rotate)"]
    IRSA["Scoped Workload Identity / OIDC IRSA Binding<br/>(kms:ViaService / EncryptionContext isolated to pii-proxy & sso-broker)"]
    MKEK["256-Bit Envelope Master KEK (master_kek / fpe_master_key in Pod RAM Only)"]
    VDEK["Per-Session Vault DEK (256-bit)<br/>HKDF-SHA256(salt='aegis-pii-vault-v1', info='session:' + session_id)"]
    FDEK["Per-Session Feistel FPE Key (256-bit)<br/>HKDF-SHA256(salt='aegis-feistel-fpe-v2', info=session_id)"]
    UDEK["Per-Session UUID Swapper Key<br/>HMAC-SHA256(key, 'aegis-uuid-v1|' + session_id + '|' + type + '|' + val)"]
    AEAD["AES-256-GCM Surrogate Ciphertext<br/>96-bit CSPRNG Nonce + AAD='session_id|tag|entity_type'"]
    FPE["6-Round Balanced Feistel Numeric FPE<br/>Luhn-Valid 16-Digit PAN & Cycle-Walked IRS 9-Digit SSN"]

    CMK --> IRSA --> MKEK
    MKEK --> VDEK --> AEAD
    MKEK --> FDEK --> FPE
    MKEK --> UDEK
```

### Key Ownership & Rotation Controls
1. **100% Customer Key Custody:** In every production Terraform topology (`deploy/terraform/design_partner_aws_vpc/main.tf`, `aws_airgap_vpc/main.tf`, `azure_gov_enclave/main.tf`, `design_partner_azure_aks/main.tf`, `design_partner_gcp_gke/main.tf`), the root Key Encryption Key (CMK) is provisioned inside the **customer's own cloud account** with hardware-backed KMS rotation enabled (`enable_key_rotation = true`) and explicit IAM `Deny` rules blocking `kms:ScheduleKeyDeletion` even during Break-Glass elevation.
2. **Domain-Separated `HKDF-SHA256` Derivation:** Raw `master_kek` bytes never encrypt records directly in the PII vault; `EnvelopeEncryptedPIIVault` (`services/pii_unmasking_proxy/vault.py`) and `FeistelNumericFPE` (`services/pii_unmasking_proxy/fpe_and_automaton.py`) derive cryptographically independent `256`-bit subkeys per `session_id` using distinct RFC 5869 salts (`aegis-pii-vault-v1` vs. `aegis-feistel-fpe-v2`).
3. **Zero-Downtime Signing & Connector Key Rotation:**
   - Delegated JWT ES256 keys rotate online via `SigningKeyRing` (`packages/aegis_core/crypto.py`) and audited Enterprise Runbook `RB-01-ZERO-DOWNTIME-KEY-ROLLOVER` (`enterprise/aegis_enterprise/automated_runbooks.py`), retaining up to `3` public verification JWKs across the `300s` `at+jwt` TTL window.
   - Upstream SAP/IdP connector credentials require **Two-Person Rule** approval (`proposer_sub != co_signer_sub`) via `DualControlGovernanceRegistry` before `EnvelopeConnectorSecretStore.rotate()` commits new `AES-256-GCM` ciphertexts.

---

## 3. Deterministic vs. Randomized Tokenization: Collision & Re-Identification Analysis

PE Report Section 2 requested explicit analysis of deterministic vs. randomized tokenization trade-offs, collision probability, and statistical re-identification risk:

| Tokenization Mode | In-Repo Implementation | Determinism Scope | Collision Risk | Re-Identification & Statistical Leak Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| **1. Sequential Session Surrogates (`<PERSON_001>`, `<IBAN_001>`)** | `EnvelopeEncryptedPIIVault.mask_entity` (`vault.py`) | **Deterministic within `session_id` only** (via `HMAC-SHA256(session_dek, type:val)`); randomized `96`-bit GCM nonce in Redis | **`0%`** (Monotonic atomic per-session counter `pii:cnt:{session_id}:{type}`) | Upstream LLM sees only semantic placeholder `<PERSON_001>` (zero length, digit, or distribution leakage). Cross-session correlation is impossible because `session_dek` changes per `session_id`. |
| **2. Format-Preserving Encryption (`FeistelNumericFPE`)** | `6`-round HMAC-SHA256 balanced Feistel over `10^14` (PAN) & cycle-walked `10^8` (SSN) (`fpe_and_automaton.py`) | **Bijective within `(session_id, lead_digit)`** | **`0%` (Mathematically Bijective Permutation):** Distinct 16-digit Luhn PANs and 9-digit IRS SSNs never collide under the same session key | Preserves SQL/BAPI schema & Luhn/IRS checksum validity for downstream tools while deriving a fresh permutation per `session_id`, defeating global rainbow tables across sessions. |
| **3. Deterministic Session UUIDs (`surrogate_format="uuid"`)** | `DeterministicUUIDSwapper` (`uuid_ner_fpe.py`) | **Deterministic within `session_id`** (`122` pseudorandom HMAC bits formatted as RFC 4122 v4 UUID) | **`< 2^-61` birthday bound** (negligible at `< 10^6` entities per 1h session) | Satisfies strict `UUID` column types in downstream REST/SQL tools without exposing entity names or cross-session linkability. |

- **Transparent Residual Metadata Disclosure:** When `entity_type == "PERSON"` is used in tag mode, `vault.py` caches `pii:sur:{session_id}:{surname_lower} -> <PERSON_NNN>` with a `3,600s` TTL to maintain coreference when an LLM or user later writes `"Dr. Vance"`. Because Redis runs inside the customer's isolated data subnet (`data_tier` SG, TLS-required, `3,600s` auto-expiry), no external party can inspect key names; high-security deployments desiring zero lowercase surname substrings in Redis keys can enable `surrogate_format="uuid"`.

---

## 4. TTL Auto-Eviction & GDPR / CCPA Right-to-Erasure (`Right to Be Forgotten`)

### 4.1 Automated Ephemeral Data Minimization
Rather than accumulating a permanent centralized "honeypot" database of plaintext->token mappings, Aegis enforces **stateless-after-1-hour PII vaulting**:
- Every L1 memory entry (`BoundedLRUTTLCache`) and L2 Redis ciphertext (`pii:tag:*`, `pii:hmac:*`, `pii:fpe:*`) expires automatically at **`3,600` seconds**. After `T + 3600s`, surrogate tokens cannot be reversed without re-presenting the original authorized source document.

### 4.2 Deterministic Subject Erasure Runbook (GDPR Art. 17 / CCPA)
When a customer's Data Protection Officer (DPO) processes a verified data-subject erasure request for `subject_id` (or raw identifier `raw_pii`):

1. **Immediate Session & Token Termination (`< 5ms`):**
   - Invoke `POST /v1/revoke/subject` (or SCIM 2.0 `DELETE /scim/v2/Users/{id}`), cascading immediate Redis `SETEX` revocations across all active `at+jwt` tokens and removing `rebac_tuples` / `rebac_group_hierarchy` grants (`services/admin_control_plane/scim_directory.py`).
2. **Primary Store Tombstoning & Purge:**
   - Execute parameterized deletion of subject-authored or subject-specific corpus documents in PostgreSQL (`DELETE FROM rag_chunks WHERE tenant_id = $1 AND document_id = ANY($2)`), passkey enrollments (`DELETE FROM durable_approver_passkeys WHERE approver_sub = $1`), and FinOps attribution rows where required by local employment/privacy law.
   - Active Redis session keys (`pii:*`) auto-evict within `<= 60` minutes (or immediately via `UNLINK` on known `session_id`).
3. **Why `audit_ledger` & 7-Year S3 WORM Immutability Never Conflict with GDPR Erasure:**
   - **Architectural De-Identification by Design:** `audit_ledger` (`001_rls_schema.sql`) **never records raw PII, prompt text, RAG document content, SSNs, or PANs**. Its `detail_json` stores only non-reversible surrogate labels (e.g., `["<PERSON_001>", "<SSN_001>"]`) whose `HKDF` session vault entries vanish after `3,600s`, alongside an opaque IdP `sub` identifier (`human_subject`). Once the customer's upstream IdP deletes the `sub -> identity` mapping, historical `audit_ledger` rows are cryptographically unlinked from the natural person.
   - **Statutory Audit Exemption:** Under **GDPR Article 17(3)(b) and 17(3)(e)** (and **CCPA Cal. Civ. Code Section 1798.105(d)(7)/(8)**), immutable security and transaction audit logs required to comply with statutory obligations (`SEC Rule 17a-4`, `SOX`, `HIPAA 45 C.F.R. § 164.316(b)(2)`) and to detect/defend against security incidents are expressly exempt from erasure.
4. **Full Tenant Offboarding via KMS Crypto-Shredding:**
   - Because each customer enclave uses a dedicated KMS CMK (`aws_kms_key.enclave_kek` / Azure Key Vault Key / GCP CryptoKey), revoking and scheduling deletion of the customer CMK cryptographically destroys all historical RDS `35`-day PITR backups, Redis snapshots, and PVC blocks simultaneously without waiting for backup rotation windows.

---

## 5. Regional Data Residency, Purpose Limitation & Zero AI Model Training Policy

1. **Sovereign Regional Data Residency:**
   - All compute (`EKS`/`AKS`/`GKE`), relational/vector storage (`RDS`/`Cloud SQL`/`Azure PG`), caches (`ElastiCache`/`Memorystore`/`Azure Redis`), and WORM buckets reside strictly within the single geographic cloud region selected by the customer (`var.aws_region` / `var.location` / `var.gcp_region`).
   - Kubernetes `NetworkPolicy` (`denyAllPublicEgress: true`), cloud NSG/Firewall egress denies, and `packages/aegis_core/egress_guard.py` enforce zero unauthorized cross-border or public-internet data transfer.
2. **Temperature-Gated Purpose Limitation (`edge_triage_router`):**
   - Prompts classified as `DataTemperature.HOT_MNPI_ONPREM_ONLY` are **prohibited from leaving the customer VPC** (`egress_permitted = False`) and route exclusively to customer-owned quantized inference (`vLLM` / `TensorRT-LLM` / `llama.cpp`).
   - Prompts classified as `WARM_PII_MASK_REQUIRED` traverse `DeterministicPIIProxy` so external frontier LLM providers (if enabled by the customer under the customer's own zero-data-retention enterprise API agreement) receive **zero raw PII/PCI/PHI**.
3. **Zero Subprocessors & Zero Customer-Data Model Training Guarantee:**
   - **Licensor Subprocessor Count for Self-Hosted Enclaves:** **`0`** (no customer runtime traffic transits Licensor servers).
   - **Contractual Zero-Training Covenant (`enterprise/LICENSE.ENTERPRISE` Section 5.2):** Neither Community Core nor Enterprise Edition collects, exports, or utilizes customer prompts, documents, embeddings, tool calls, or outputs to pre-train, fine-tune, distill, or evaluate any foundation or multi-tenant AI model.
