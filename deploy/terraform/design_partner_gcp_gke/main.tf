# =============================================================================
# Design-Partner Single-Tenant Google Cloud Enclave (`hashicorp/google` v6)
# Zero-IGW Custom VPC (`delete_default_routes_on_create = true`) + Restricted
# Private Google Access (`199.36.153.8/30`) + Cloud KMS HSM KEK (90d Rotation) +
# Regional HA Cloud SQL PostgreSQL 17 (FORCE RLS, ENCRYPTED_ONLY, 35-Backup PITR) +
# Memorystore Redis 7.0 HA (SERVER_AUTHENTICATION TLS, `noeviction`) + Private
# GKE (CPU + NVIDIA L4 `g2-standard-8` GPU Pools, Calico NetworkPolicy, Workload
# Identity) + 7-Year Locked GCS WORM Audit Bucket + FinOps USD 5,000 Budget.
# =============================================================================

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.gcp_region
}

# -----------------------------------------------------------------------------
# Input Variables
# -----------------------------------------------------------------------------

variable "project_id" {
  type        = string
  default     = "aegis-partner-alpha-prod"
  description = "Dedicated single-tenant GCP Project ID hosting the design-partner cell"
}

variable "gcp_region" {
  type        = string
  default     = "us-central1"
  description = "GCP region hosting the private GKE, Cloud SQL PG17, and Memorystore enclave"
}

variable "name_prefix" {
  type        = string
  default     = "aegis-partner-alpha"
  description = "Canonical resource prefix for the single-tenant GCP enclave"
}

variable "vpc_cidr" {
  type        = string
  default     = "10.244.0.0/16"
  description = "Primary /16 CIDR umbrella for the isolated GCP enclave"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && var.vpc_cidr != "0.0.0.0/0" && endswith(var.vpc_cidr, "/16")
    error_message = "vpc_cidr must be a valid non-wildcard private /16 IPv4 CIDR block."
  }
}

variable "gke_master_ipv4_cidr" {
  type        = string
  default     = "172.16.244.0/28"
  description = "Dedicated /28 private control-plane CIDR for the private GKE master endpoint"
}

variable "k8s_namespace" {
  type        = string
  default     = "aegis-system"
  description = "Kubernetes namespace hosting Aegis microservices for GKE Workload Identity"
}

variable "billing_account_id" {
  type        = string
  default     = ""
  description = "Optional Cloud Billing Account ID (`012345-6789AB-CDEF01`) to attach the USD 5,000 FinOps budget"
}

variable "monthly_budget_limit_usd" {
  type        = string
  default     = "5000"
  description = "Monthly FinOps Cloud Billing Budget guardrail in USD"
}

variable "secops_alert_email" {
  type        = string
  default     = "secops-siem@aegis.internal"
  description = "Primary SecOps / SIEM notification email for Break-Glass & enclave alerts"
}

locals {
  common_labels = {
    platform   = "aegis-enterprise-ai"
    enclave    = var.name_prefix
    compliance = "soc2-hipaa-sec17a4-worm"
    managed_by = "terraform"
  }

  gke_nodes_cidr      = cidrsubnet(var.vpc_cidr, 4, 0) # 10.244.0.0/20
  isolated_data_cidr  = cidrsubnet(var.vpc_cidr, 4, 4) # 10.244.64.0/20
  gke_pods_cidr       = "10.245.0.0/16"
  gke_services_cidr   = "10.246.0.0/20"
  psa_peering_cidr    = "10.244.240.0/20"
  private_google_cidr = "199.36.153.8/30" # private.googleapis.com VIPs (zero public internet)

  workload_identities = {
    sso_broker = {
      gsa_account_id = "aegis-sso-broker"
      k8s_sa_name    = "aegis-sso-broker"
      display_name   = "Aegis RFC 8693 SSO Delegation Broker Workload Identity"
      project_roles  = ["roles/secretmanager.secretAccessor", "roles/cloudsql.client"]
    }
    secure_rag = {
      gsa_account_id = "aegis-secure-rag"
      k8s_sa_name    = "aegis-secure-rag"
      display_name   = "Aegis PostgreSQL FORCE RLS Secure RAG Engine Workload Identity"
      project_roles  = ["roles/secretmanager.secretAccessor", "roles/cloudsql.client"]
    }
    pii_proxy = {
      gsa_account_id = "aegis-pii-proxy"
      k8s_sa_name    = "aegis-pii-proxy"
      display_name   = "Aegis Deterministic Envelope PII Unmasking Proxy Workload Identity"
      project_roles  = ["roles/cloudkms.cryptoKeyEncrypterDecrypter"]
    }
    admin_control_plane = {
      gsa_account_id = "aegis-admin-control-plane"
      k8s_sa_name    = "aegis-admin-control-plane"
      display_name   = "Aegis Admin Control Plane WORM Audit Writer Workload Identity"
      project_roles  = []
    }
  }

  workload_project_role_bindings = merge([
    for wi_key, wi in local.workload_identities : {
      for role in wi.project_roles : "${wi_key}:${role}" => {
        wi_key = wi_key
        role   = role
      }
    }
  ]...)
}

# -----------------------------------------------------------------------------
# Cloud KMS Key Ring & 90-Day Auto-Rotating HSM Envelope KEK
# -----------------------------------------------------------------------------

resource "google_kms_key_ring" "enclave" {
  name     = "${var.name_prefix}-enclave-kr"
  location = var.gcp_region
}

resource "google_kms_crypto_key" "enclave_kek" {
  name            = "${var.name_prefix}-enclave-kek"
  key_ring        = google_kms_key_ring.enclave.id
  purpose         = "ENCRYPT_DECRYPT"
  rotation_period = "7776000s" # 90 days

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }

  labels = local.common_labels

  lifecycle {
    prevent_destroy = true
  }
}

# -----------------------------------------------------------------------------
# Zero-IGW Custom VPC, Flow-Logged Private Subnets, PSA & Explicit Egress DENY
# -----------------------------------------------------------------------------

resource "google_compute_network" "enclave_vpc" {
  name                            = "${var.name_prefix}-zero-egress-vpc"
  auto_create_subnetworks         = false
  routing_mode                    = "REGIONAL"
  delete_default_routes_on_create = true
}

resource "google_compute_route" "private_google_access_vip" {
  name             = "${var.name_prefix}-pga-vip-route"
  network          = google_compute_network.enclave_vpc.id
  dest_range       = local.private_google_cidr
  priority         = 1000
  next_hop_gateway = "default-internet-gateway"
  description      = "Routes strictly 199.36.153.8/30 (private.googleapis.com) inside Google backbone; 0.0.0.0/0 remains blackholed"
}

resource "google_compute_subnetwork" "gke_nodes" {
  name                     = "${var.name_prefix}-snet-gke-nodes"
  ip_cidr_range            = local.gke_nodes_cidr
  region                   = var.gcp_region
  network                  = google_compute_network.enclave_vpc.id
  private_ip_google_access = true

  secondary_ip_range {
    range_name    = "gke-pods-range"
    ip_cidr_range = local.gke_pods_cidr
  }

  secondary_ip_range {
    range_name    = "gke-services-range"
    ip_cidr_range = local.gke_services_cidr
  }

  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 1.0
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_subnetwork" "isolated_data" {
  name                     = "${var.name_prefix}-snet-isolated-data"
  ip_cidr_range            = local.isolated_data_cidr
  region                   = var.gcp_region
  network                  = google_compute_network.enclave_vpc.id
  private_ip_google_access = true

  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 1.0
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_global_address" "private_service_access" {
  name          = "${var.name_prefix}-psa-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  address       = split("/", local.psa_peering_cidr)[0]
  prefix_length = tonumber(split("/", local.psa_peering_cidr)[1])
  network       = google_compute_network.enclave_vpc.id
}

resource "google_service_networking_connection" "private_service_access" {
  network                 = google_compute_network.enclave_vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_service_access.name]
}

resource "google_compute_firewall" "allow_internal_and_private_google_egress" {
  name      = "${var.name_prefix}-allow-internal-and-pga-egress"
  network   = google_compute_network.enclave_vpc.name
  direction = "EGRESS"
  priority  = 1000

  destination_ranges = [
    var.vpc_cidr,
    local.gke_pods_cidr,
    local.gke_services_cidr,
    var.gke_master_ipv4_cidr,
    local.private_google_cidr,
  ]

  allow {
    protocol = "tcp"
    ports    = ["443", "5432", "6379", "8000", "8080-8095", "10250", "15012", "15020"]
  }

  allow {
    protocol = "udp"
    ports    = ["53"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "deny_all_public_internet_egress" {
  name               = "${var.name_prefix}-deny-all-internet-egress"
  network            = google_compute_network.enclave_vpc.name
  direction          = "EGRESS"
  priority           = 65534
  destination_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "allow_intra_enclave_ingress" {
  name      = "${var.name_prefix}-allow-intra-enclave-ingress"
  network   = google_compute_network.enclave_vpc.name
  direction = "INGRESS"
  priority  = 1000

  source_ranges = [
    local.gke_nodes_cidr,
    local.gke_pods_cidr,
    var.gke_master_ipv4_cidr,
  ]

  allow {
    protocol = "tcp"
    ports    = ["443", "5432", "6379", "8000", "8080-8095", "10250", "15012", "15020"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# -----------------------------------------------------------------------------
# Private GKE Cluster + Multi-Zone CPU Pool + Tainted NVIDIA L4 GPU Pool
# -----------------------------------------------------------------------------

resource "google_service_account" "gke_nodes" {
  account_id   = "${substr(var.name_prefix, 0, 18)}-gke-nodes"
  display_name = "Least-Privilege GKE Worker Node Service Account"
}

resource "google_project_iam_member" "gke_nodes_least_privilege" {
  for_each = toset([
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
    "roles/artifactregistry.reader",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.gke_nodes.email}"
}

resource "google_container_cluster" "aegis" {
  name                     = "${var.name_prefix}-gke"
  location                 = var.gcp_region
  network                  = google_compute_network.enclave_vpc.id
  subnetwork               = google_compute_subnetwork.gke_nodes.id
  networking_mode          = "VPC_NATIVE"
  remove_default_node_pool = true
  initial_node_count       = 1
  deletion_protection      = true

  release_channel {
    channel = "REGULAR"
  }

  ip_allocation_policy {
    cluster_secondary_range_name  = "gke-pods-range"
    services_secondary_range_name = "gke-services-range"
  }

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
    master_ipv4_cidr_block  = var.gke_master_ipv4_cidr
  }

  master_authorized_networks_config {
    cidr_blocks {
      cidr_block   = var.vpc_cidr
      display_name = "enclave-internal-vpc-only"
    }
  }

  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }

  network_policy {
    enabled  = true
    provider = "CALICO"
  }

  addons_config {
    network_policy_config {
      disabled = false
    }
  }

  database_encryption {
    state    = "ENCRYPTED"
    key_name = google_kms_crypto_key.enclave_kek.id
  }

  binary_authorization {
    evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
  }

  enable_shielded_nodes = true

  logging_config {
    enable_components = ["SYSTEM_COMPONENTS", "WORKLOADS", "APISERVER"]
  }

  monitoring_config {
    enable_components = ["SYSTEM_COMPONENTS"]
  }

  resource_labels = local.common_labels
}

resource "google_container_node_pool" "core_cpu" {
  name       = "${var.name_prefix}-core-cpu-pool"
  location   = var.gcp_region
  cluster    = google_container_cluster.aegis.name
  node_count = 1

  autoscaling {
    min_node_count = 1
    max_node_count = 4
  }

  management {
    auto_repair  = true
    auto_upgrade = true
  }

  node_config {
    machine_type    = "n2-standard-8"
    disk_size_gb    = 128
    disk_type       = "pd-ssd"
    service_account = google_service_account.gke_nodes.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]

    labels = {
      "aegis.io/workload-tier" = "core-cpu"
    }

    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
  }
}

resource "google_container_node_pool" "vllm_l4_gpu" {
  name       = "${var.name_prefix}-l4-gpu-pool"
  location   = var.gcp_region
  cluster    = google_container_cluster.aegis.name
  node_count = 1

  autoscaling {
    min_node_count = 1
    max_node_count = 4
  }

  management {
    auto_repair  = true
    auto_upgrade = true
  }

  node_config {
    machine_type    = "g2-standard-8"
    disk_size_gb    = 256
    disk_type       = "pd-ssd"
    service_account = google_service_account.gke_nodes.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]

    guest_accelerator {
      type  = "nvidia-l4"
      count = 1
      gpu_driver_installation_config {
        gpu_driver_version = "LATEST"
      }
    }

    labels = {
      "aegis.io/accelerator" = "nvidia-l4"
    }

    taint {
      key    = "nvidia.com/gpu"
      value  = "present"
      effect = "NO_SCHEDULE"
    }

    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
  }
}

# -----------------------------------------------------------------------------
# GKE Workload Identity Google Service Accounts & Least-Privilege IAM Bindings
# -----------------------------------------------------------------------------

resource "google_service_account" "aegis_workloads" {
  for_each     = local.workload_identities
  account_id   = each.value.gsa_account_id
  display_name = each.value.display_name
}

resource "google_service_account_iam_member" "workload_identity_binding" {
  for_each           = local.workload_identities
  service_account_id = google_service_account.aegis_workloads[each.key].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[${var.k8s_namespace}/${each.value.k8s_sa_name}]"
}

resource "google_project_iam_member" "workload_least_privilege_roles" {
  for_each = local.workload_project_role_bindings
  project  = var.project_id
  role     = each.value.role
  member   = "serviceAccount:${google_service_account.aegis_workloads[each.value.wi_key].email}"
}

resource "google_storage_bucket_iam_member" "admin_control_plane_worm_creator" {
  bucket = google_storage_bucket.worm_audit_archive.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.aegis_workloads["admin_control_plane"].email}"
}

resource "google_storage_bucket_iam_member" "admin_control_plane_worm_viewer" {
  bucket = google_storage_bucket.worm_audit_archive.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.aegis_workloads["admin_control_plane"].email}"
}

# -----------------------------------------------------------------------------
# Regional HA Cloud SQL PostgreSQL 17 (FORCE RLS, ENCRYPTED_ONLY, 35d Backup)
# -----------------------------------------------------------------------------

resource "google_sql_database_instance" "postgres_rls" {
  name                = "${var.name_prefix}-pg17-rls"
  region              = var.gcp_region
  database_version    = "POSTGRES_17"
  deletion_protection = true
  encryption_key_name = google_kms_crypto_key.enclave_kek.id

  settings {
    tier                        = "db-custom-4-16384"
    edition                     = "ENTERPRISE"
    availability_type           = "REGIONAL"
    disk_type                   = "PD_SSD"
    disk_size                   = 100
    disk_autoresize             = true
    disk_autoresize_limit       = 1000
    deletion_protection_enabled = true

    ip_configuration {
      ipv4_enabled                                  = false
      private_network                               = google_compute_network.enclave_vpc.id
      ssl_mode                                      = "ENCRYPTED_ONLY"
      enable_private_path_for_google_cloud_services = true
    }

    backup_configuration {
      enabled                        = true
      start_time                     = "03:00"
      point_in_time_recovery_enabled = true
      transaction_log_retention_days = 7

      backup_retention_settings {
        retained_backups = 35
        retention_unit   = "COUNT"
      }
    }

    insights_config {
      query_insights_enabled  = true
      record_application_tags = true
      record_client_address   = false
    }

    database_flags {
      name  = "cloudsql.iam_authentication"
      value = "on"
    }

    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    user_labels = local.common_labels
  }

  depends_on = [google_service_networking_connection.private_service_access]
}

resource "google_sql_database" "aegis" {
  name     = "aegis"
  instance = google_sql_database_instance.postgres_rls.name
}

# -----------------------------------------------------------------------------
# Memorystore Redis 7.0 HA (SERVER_AUTHENTICATION TLS, PSA, `noeviction`)
# -----------------------------------------------------------------------------

resource "google_redis_instance" "redis_revocation" {
  name                    = "${var.name_prefix}-redis-rev"
  region                  = var.gcp_region
  tier                    = "STANDARD_HA"
  memory_size_gb          = 5
  redis_version           = "REDIS_7_0"
  auth_enabled            = true
  transit_encryption_mode = "SERVER_AUTHENTICATION"
  connect_mode            = "PRIVATE_SERVICE_ACCESS"
  authorized_network      = google_compute_network.enclave_vpc.id
  customer_managed_key    = google_kms_crypto_key.enclave_kek.id

  redis_configs = {
    "maxmemory-policy" = "noeviction"
  }

  persistence_config {
    persistence_mode    = "RDB"
    rdb_snapshot_period = "TWELVE_HOURS"
  }

  labels = local.common_labels

  depends_on = [google_service_networking_connection.private_service_access]
}

# -----------------------------------------------------------------------------
# 7-Year SEC 17a-4 / HIPAA Locked GCS WORM Audit Archive Bucket (220,752,000s)
# -----------------------------------------------------------------------------

resource "google_storage_bucket" "worm_audit_archive" {
  name                        = "${var.project_id}-${var.name_prefix}-worm-ledger"
  location                    = upper(var.gcp_region)
  storage_class               = "STANDARD"
  force_destroy               = false
  public_access_prevention    = "enforced"
  uniform_bucket_level_access = true

  versioning {
    enabled = true
  }

  retention_policy {
    is_locked        = true
    retention_period = 220752000 # 7 years (7 * 365 * 86400s)
  }

  encryption {
    default_kms_key_name = google_kms_crypto_key.enclave_kek.id
  }

  labels = local.common_labels
}

# -----------------------------------------------------------------------------
# 365-Day Cloud Logging Bucket, Break-Glass SIEM Alert & Optional FinOps Budget
# -----------------------------------------------------------------------------

resource "google_logging_project_bucket_config" "enclave_audit_365d" {
  project        = var.project_id
  location       = var.gcp_region
  bucket_id      = "${var.name_prefix}-audit-logs-365d"
  retention_days = 365
  locked         = true
}

resource "google_monitoring_notification_channel" "secops_siem_email" {
  display_name = "Aegis Enclave SecOps & FinOps Notification Channel"
  type         = "email"
  labels = {
    email_address = var.secops_alert_email
  }
}

resource "google_billing_budget" "enclave_monthly_guardrail" {
  count           = var.billing_account_id != "" ? 1 : 0
  billing_account = var.billing_account_id
  display_name    = "${var.name_prefix}-monthly-enclave-budget"

  budget_filter {
    projects = ["projects/${var.project_id}"]
  }

  amount {
    specified_amount {
      currency_code = "USD"
      units         = var.monthly_budget_limit_usd
    }
  }

  threshold_rules {
    threshold_percent = 0.8
    spend_basis       = "CURRENT_SPEND"
  }

  threshold_rules {
    threshold_percent = 1.0
    spend_basis       = "FORECASTED_SPEND"
  }

  threshold_rules {
    threshold_percent = 1.0
    spend_basis       = "CURRENT_SPEND"
  }

  all_updates_rule {
    monitoring_notification_channels = [
      google_monitoring_notification_channel.secops_siem_email.id,
    ]
    disable_default_iam_recipients = true
  }
}

# -----------------------------------------------------------------------------
# Enclave Outputs
# -----------------------------------------------------------------------------

output "design_partner_gcp_endpoints" {
  value = {
    vpc_id                 = google_compute_network.enclave_vpc.id
    gke_cluster_name       = google_container_cluster.aegis.name
    cpu_node_pool_name     = google_container_node_pool.core_cpu.name
    gpu_node_pool_name     = google_container_node_pool.vllm_l4_gpu.name
    workload_identity_pool = "${var.project_id}.svc.id.goog"
    postgres_private_ip    = google_sql_database_instance.postgres_rls.private_ip_address
    redis_host             = google_redis_instance.redis_revocation.host
    kms_kek_id             = google_kms_crypto_key.enclave_kek.id
    worm_audit_bucket      = google_storage_bucket.worm_audit_archive.name
    workload_service_accounts = {
      for k, gsa in google_service_account.aegis_workloads : k => gsa.email
    }
  }
}
