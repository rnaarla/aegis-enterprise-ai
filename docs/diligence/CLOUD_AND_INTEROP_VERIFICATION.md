# Aegis Enterprise AI — Multi-Cloud Enclave & Live OSS Interop Verification Guide

> **Audience**: Technical Due Diligence Reviewers, Cloud Security Architects, CISO Assessors, and Platform SREs  
> **Stacks Covered**: AWS (`deploy/terraform/design_partner_aws_vpc`), Azure (`deploy/terraform/design_partner_azure_aks`), GCP (`deploy/terraform/design_partner_gcp_gke`), Sovereign IL5 (`deploy/terraform/azure_gov_enclave`), Multi-Cloud Helm Overlays (`values-design-partner.yaml`, `values-aks.yaml`, `values-gke.yaml`), and Live OSS Interop (`deploy/docker-compose.interop.yml`)

---

## 1. Provider-Backed Multi-Cloud Enclave Security & SRE Parity Matrix

All three commercial design-partner stacks use genuine, version-pinned upstream Terraform providers (`hashicorp/aws ~> 5.0`, `hashicorp/azurerm ~> 4.0`, `hashicorp/google ~> 6.0`) enforcing identical zero-trust security, high-availability, disaster-recovery, and FinOps invariants:

| Control Domain | AWS Enclave (`design_partner_aws_vpc`) | Azure Enclave (`design_partner_azure_aks`) | GCP Enclave (`design_partner_gcp_gke`) |
| :--- | :--- | :--- | :--- |
| **Provider & Schema** | `hashicorp/aws ~> 5.0` | `hashicorp/azurerm ~> 4.0` (`skip_provider_registration = true`) | `hashicorp/google ~> 6.0` |
| **Zero-Egress Network** | `/16` VPC (`10.240.0.0/16`), zero IGW/NAT, blackhole RTs, S3 Gateway + 11 PrivateLink Interface Endpoints | `/16` VNet (`10.242.0.0/16`), 3 subnets (`default_outbound_access_enabled = false`), NSG `Outbound Deny` to `Internet`, 4 Private Endpoints | `/16` Custom VPC (`10.244.0.0/16`, `delete_default_routes_on_create = true`), Private Google Access (`199.36.153.8/30`), Firewall `DENY EGRESS 0.0.0.0/0` |
| **Customer-Managed KEK** | `aws_kms_key` (annual auto-rotation, 30d window, `kms:ViaService` + `EncryptionContext` policy) | `azurerm_key_vault` (`premium`, RBAC, private-only, 90d soft-delete, purge protection) + `RSA-HSM` 4096 `azurerm_key_vault_key` | `google_kms_key_ring` + HSM `google_kms_crypto_key` (`rotation_period = "7776000s"`, `prevent_destroy = true`) |
| **Private K8s + GPU Pool** | Private `aws_eks_cluster` (1.31) + `m7i.xlarge` CPU pool + tainted `g6.xlarge` (NVIDIA L4) GPU pool | Private `azurerm_kubernetes_cluster` (`local_account_disabled = true`, Azure Policy, Calico) + `Standard_D8s_v5` CPU + tainted `Standard_NC8as_T4_v3` GPU pool | Private `google_container_cluster` (`enable_private_endpoint = true`, Calico NetworkPolicy, Binary Auth, CMEK etcd) + `n2-standard-8` CPU + tainted `g2-standard-8` (`nvidia-l4`) GPU pool |
| **Workload Identity** | OIDC IRSA (`aws_iam_openid_connect_provider` + 4 scoped IAM roles) | Entra Workload Identity (`oidc_issuer_enabled`, 4 `azurerm_user_assigned_identity` + `azurerm_federated_identity_credential`s) | GKE Workload Identity (`${project_id}.svc.id.goog`, 4 `google_service_account` + `roles/iam.workloadIdentityUser` bindings) |
| **Managed Postgres RLS** | Multi-AZ `aws_db_instance` PG 17.2 (`rds.force_ssl=1`, `pgaudit`, 35d PITR, deletion protection) | Zone-Redundant `azurerm_postgresql_flexible_server` PG 16 (`require_secure_transport=ON`, 35d Geo-PITR, private-only) | Regional HA `google_sql_database_instance` `POSTGRES_17` (`ipv4_enabled=false`, `ENCRYPTED_ONLY`, 35 retained backups + 7d WAL PITR, `pgaudit`) |
| **Managed Redis (`noeviction`)** | 3-node Multi-AZ `aws_elasticache_replication_group` Redis 7.1 (TLS required, `noeviction`) | Zone-Redundant Premium `azurerm_redis_cache` (`minimum_tls_version = "1.2"`, private-only, `noeviction`) | `STANDARD_HA` `google_redis_instance` `REDIS_7_0` (`SERVER_AUTHENTICATION` TLS, Private Service Access, `noeviction`) |
| **7-Year WORM Audit** | `aws_s3_bucket_object_lock_configuration` (`COMPLIANCE`, 7 years) + KMS SSE | `azurerm_storage_account` (`GZRS`, locked `immutability_policy` 2,555 days, `shared_access_key_enabled = false`) | `google_storage_bucket` (locked `retention_policy` `220752000s` = 7 years, `public_access_prevention = "enforced"`, CMEK) |
| **365-Day Audit / SIEM** | KMS-encrypted CloudWatch VPC Flow Logs, EKS Control Plane & CloudTrail logs (365d) | `azurerm_log_analytics_workspace` (`retention_in_days = 365`, private ingestion/query) | Subnet VPC Flow Logs (`flow_sampling = 1.0`) + locked 365-day `google_logging_project_bucket_config` |
| **FinOps Guardrail** | `aws_budgets_budget` (`USD 5,000` monthly; 80% actual, 100% forecast/actual alerts) | `azurerm_consumption_budget_resource_group` (`USD 5,000` monthly; 80% actual, 100% forecast/actual alerts) | `google_billing_budget` (`USD 5,000` monthly; 80% current, 100% forecast/current alerts when `billing_account_id` set) |
| **Remote State Locking** | `backend "s3"` (`encrypt = true`, native `.tflock` `use_lockfile = true`) | `backend "azurerm"` (`use_azuread_auth = true`, native Azure Blob lease locking) | `backend "gcs"` (CMEK + native GCS object-generation `.tflock` locking) |

---

## 2. Cell-Per-Cloud Federation Model

Rather than stretching a single flat Kubernetes cluster or shared database across cloud providers over brittle cross-cloud VPNs, Aegis enforces a **Cell-Per-Cloud Shared-Nothing Data Plane** architecture:

```mermaid
flowchart TD
    IdP["Enterprise Workforce IdP (Okta / Entra ID / PingFederate / Keycloak)<br/>Issues Short-Lived RS256/ES256 Workforce OIDC JWTs"]
    GitOps["Signed Supply Chain (Cosign + SLSA Provenance + Helm Chart)<br/>Immutable @sha256 Digests Mirrored into Cloud-Local Private Registries"]

    subgraph AWS["Cell A: AWS Sovereign Enclave (us-east-1)"]
        ECR["Private ECR + S3 Gateway"]
        EKS["Private EKS + NVIDIA L4 Pool<br/>values-design-partner.yaml"]
        AWSData["RDS PG17 FORCE RLS + ElastiCache Redis 7 + S3 7y WORM"]
        ECR --> EKS --> AWSData
    end

    subgraph Azure["Cell B: Azure Commercial Enclave (eastus2)"]
        ACR["Private ACR + Private Link"]
        AKS["Private AKS + NVIDIA T4 Pool<br/>values-aks.yaml"]
        AzData["PG Flexible 16 FORCE RLS + Premium Redis + Immutable Blob 7y WORM"]
        ACR --> AKS --> AzData
    end

    subgraph GCP["Cell C: GCP Sovereign Enclave (us-central1)"]
        GAR["Artifact Registry + PGA 199.36.153.8/30"]
        GKE["Private GKE + NVIDIA L4 Pool<br/>values-gke.yaml"]
        GCPData["Cloud SQL PG17 FORCE RLS + Memorystore Redis 7 + GCS 7y WORM"]
        GAR --> GKE --> GCPData
    end

    IdP -->|"OIDC Token Exchange (RFC 8693)"| EKS
    IdP -->|"OIDC Token Exchange (RFC 8693)"| AKS
    IdP -->|"OIDC Token Exchange (RFC 8693)"| GKE
    GitOps --> ECR
    GitOps --> ACR
    GitOps --> GAR
```

### Core Architectural Properties
1. **Zero Cross-Cloud Data-Plane Replication of Regulated MNPI/PII/PHI**: Every regional/cloud cell owns its own KMS/Key Vault HSM KEK, its own `FORCE ROW LEVEL SECURITY` PostgreSQL cluster, its own `noeviction` Redis revocation ring, and its own 7-year WORM audit archive. Compromising or misconfiguring one cell cannot decrypt or query another cell's corpus.
2. **Uniform Workload Artifacts, Cloud-Native Overlays**: All 8 Aegis control/data-plane services and the `vllm-awq-enclave` GPU inference service deploy from the single Helm chart (`deploy/helm/aegis`) using thin cloud overlays:
   - **AWS EKS**: `values-design-partner.yaml` (`storageClassName: "gp3"`, `acceleratorLabel: nvidia-l4`, EKS IRSA `eks.amazonaws.com/role-arn`)
   - **Azure AKS**: `values-aks.yaml` (`storageClassName: "managed-csi"`, `acceleratorLabel: nvidia-t4`, Entra Workload Identity `azure.workload.identity/client-id`)
   - **GCP GKE**: `values-gke.yaml` (`storageClassName: "premium-rwo"`, `acceleratorLabel: nvidia-l4`, GKE Workload Identity `iam.gke.io/gcp-service-account`)
3. **Federated Identity Without Shared Signing Keys**: Each cell's `sso-delegation-broker` validates workforce tokens against the enterprise IdP's JWKS endpoint (cached locally with TTL + single-flight refresh) and mints cell-scoped, DPoP-bound (`RFC 9449`) ES256 `at+jwt` tokens valid for `<= 300` seconds only inside that enclave.

---

## 3. Live Non-Twin OSS Wire-Protocol Interop Validation (`deploy/docker-compose.interop.yml`)

While `make demo` and `deploy/docker-compose.demo.yml` provide a zero-config guided buyer sandbox, technical diligence teams frequently want to verify **production-mode (`prod-runtime`) Aegis containers** communicating over real TCP/HTTP/PostgreSQL/Redis wire protocols against **unmodified upstream OSS servers** with zero `enterprise_twin` Python code present in the container filesystem.

### 3.1 What `deploy/docker-compose.interop.yml` Boots
- **`postgres-rls` (`pgvector/pgvector:pg17`)**: Initializes `001_rls_schema.sql` and `002_init_non_superuser.sql` (`aegis_service_user` with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
- **`redis-revocation` (`redis:7.4-alpine`)**: Runs with `--appendonly yes --maxmemory-policy noeviction` for atomic cross-replica DPoP `jti` replay protection and token revocation.
- **`keycloak-idp` (`quay.io/keycloak/keycloak:26.0`)**: Imports the `meridian` OIDC realm (`keycloak_realm_meridian.json`) and serves live RS256 OIDC discovery and JWKS certificates at `http://keycloak-idp:8080/realms/meridian/protocol/openid-connect/certs`.
- **`temporal-server` (`temporalio/auto-setup:1.25.2`)**: Boots a real Temporal gRPC workflow service (`:7233`) backed by PostgreSQL 17.
- **`llamacpp-local-llm` (`ghcr.io/ggerganov/llama.cpp:server`)**: Optional `--profile local-llm` OpenAI-compatible local GGUF inference server (`:8000`) so the base interop stack boots rapidly without requiring a multi-GB model weight download.
- **Production-Mode Aegis Containers (`sso-delegation-broker`, `secure-rag-engine`, `edge-triage-router`)**: Built strictly with `target: prod-runtime`, `AEGIS_DEMO_TWIN_ENABLED="false"`, `user: "65532:65532"`, `read_only: true`, `cap_drop: [ALL]`, and `AEGIS_POSTGRES_DSN=postgresql://aegis_service_user:...@postgres-rls:5432/aegis`.

### 3.2 Step-by-Step Wire-Protocol Verification Commands

```bash
# 1. Validate Compose topology statically (both base and local-llm profiles)
docker compose -f deploy/docker-compose.interop.yml config --quiet
docker compose -f deploy/docker-compose.interop.yml --profile local-llm config --quiet

# 2. Boot the live non-twin OSS interop stack
docker compose -f deploy/docker-compose.interop.yml up --build -d

# 3. Verify all production-mode Aegis services pass /healthz and /readyz
curl -fsS http://127.0.0.1:8081/readyz | jq .
curl -fsS http://127.0.0.1:8084/readyz | jq .
curl -fsS http://127.0.0.1:8088/readyz | jq .

# 4. Verify live Keycloak 26 RS256 OIDC discovery & Broker ES256 JWKS endpoints
curl -fsS http://127.0.0.1:18080/realms/meridian/.well-known/openid-configuration | jq '{issuer, jwks_uri}'
curl -fsS http://127.0.0.1:8081/.well-known/jwks.json | jq .

# 5. Confirm zero enterprise_twin module exists inside the running prod-runtime image
docker compose -f deploy/docker-compose.interop.yml exec sso-delegation-broker \
  python -c "import importlib.util, os; assert os.getuid() == 65532; assert importlib.util.find_spec('enterprise_twin') is None; print('VERIFIED_PROD_RUNTIME_NO_TWIN')"

# 6. Tear down interop containers and ephemeral volumes when finished
docker compose -f deploy/docker-compose.interop.yml down -v
```

To also launch the local `llama.cpp` GGUF inference server, place a quantized `.gguf` model in `./deploy/models/` and run:

```bash
AEGIS_GGUF_MODELS_DIR=./deploy/models \
AEGIS_GGUF_MODEL_FILE=qwen2.5-3b-instruct-q4_k_m.gguf \
AEGIS_VLLM_BASE_URL=http://llamacpp-local-llm:8000/v1 \
docker compose -f deploy/docker-compose.interop.yml --profile local-llm up --build -d
```

---

## 4. Static Verification Commands & Honest Pre-Apply Cloud Prerequisites

### 4.1 Offline / CI Verification Suite
Run the following commands locally or in CI without cloud credentials:

```bash
# Multi-cloud Helm strict lint (base + AKS + GKE + AWS design-partner)
helm lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml -f deploy/helm/aegis/values-design-partner.yaml
helm lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml -f deploy/helm/aegis/values-aks.yaml
helm lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml -f deploy/helm/aegis/values-gke.yaml

# Multi-cloud Terraform formatting & provider-schema validation
terraform fmt -check -recursive deploy/terraform
terraform -chdir=deploy/terraform/design_partner_aws_vpc init -backend=false -input=false && terraform -chdir=deploy/terraform/design_partner_aws_vpc validate
terraform -chdir=deploy/terraform/design_partner_azure_aks init -backend=false -input=false && terraform -chdir=deploy/terraform/design_partner_azure_aks validate
terraform -chdir=deploy/terraform/design_partner_gcp_gke init -backend=false -input=false && terraform -chdir=deploy/terraform/design_partner_gcp_gke validate
```

### 4.2 Honest Pre-Apply Prerequisites Before Live Cloud `terraform apply`
Static `terraform validate` and `helm lint --strict` prove HCL syntax, provider resource/attribute schema conformance (`aws` v5, `azurerm` v4, `google` v6), and Kubernetes manifest structure, **not** live cloud quota or account readiness. Before executing `terraform apply` in a customer or design-partner cloud account, operators must complete these prerequisites:

1. **Remote State Bootstrap (`backend.hcl`)**: Pre-create the encrypted remote state bucket/container (`S3` with KMS + `use_lockfile = true`, `Azure Blob` container with Entra RBAC, or `GCS` bucket with Cloud KMS CMEK), copy `backend.tf.example` to `backend.hcl`, and initialize via `terraform init -backend-config=backend.hcl`.
2. **Cloud Provider API & Resource Provider Registration**:
   - **Azure** (`skip_provider_registration = true`): Pre-register `Microsoft.ContainerService`, `Microsoft.DBforPostgreSQL`, `Microsoft.Cache`, `Microsoft.KeyVault`, `Microsoft.Storage`, `Microsoft.Network`, `Microsoft.OperationalInsights`, and `Microsoft.Consumption` in the target subscription.
   - **GCP**: Enable `compute.googleapis.com`, `container.googleapis.com`, `sqladmin.googleapis.com`, `redis.googleapis.com`, `cloudkms.googleapis.com`, `servicenetworking.googleapis.com`, `logging.googleapis.com`, `monitoring.googleapis.com`, and `billingbudgets.googleapis.com`, and grant the Cloud KMS key's `roles/cloudkms.cryptoKeyEncrypterDecrypter` to the project's Google-managed service agents (GKE, Cloud SQL, Memorystore, Cloud Storage) prior to CMEK attachment.
3. **GPU Quota Approval**: Request regional vCPU quota for NVIDIA GPU instance families prior to node-pool creation (`g6.xlarge` on AWS, `Standard_NC8as_T4_v3` on Azure, or `g2-standard-8` + `NVIDIA_L4_GPUS` on GCP).
4. **Private Container Registry & Model Weight Mirroring**: Because all three enclaves block outbound public internet (`0.0.0.0/0` / `Internet`), mirror Cosign-signed `@sha256`-pinned Aegis images and quantized AWQ model weights into the enclave's private registry (`ECR`, `ACR` with Private Endpoint, or `Artifact Registry` via Private Google Access) or ingest via `deploy/zarf/zarf.yaml` before `helm upgrade --install`.
5. **One-Time Database Role Bootstrap**: After managed PostgreSQL provisioning, run `001_rls_schema.sql` and `deploy/docker/init-non-superuser.sql` once from an enclave migration job as `aegis_migrator`, then bind `AEGIS_POSTGRES_DSN` in Secrets Manager / Key Vault / Secret Manager strictly to `aegis_service_user` (`NOBYPASSRLS`).
