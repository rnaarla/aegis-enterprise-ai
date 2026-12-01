# =============================================================================
# Design-Partner Single-Tenant Azure Commercial Enclave (`hashicorp/azurerm` v4)
# Zero-Egress Private Link VNet + Key Vault HSM KEK + Zone-Redundant PostgreSQL
# Flexible Server 16 (TLS-Only, 35d Geo-PITR) + Premium Azure Cache for Redis
# (TLS 1.2+, `noeviction`) + Private AKS (System CPU + NVIDIA T4 GPU Pools) +
# Entra Workload Identity Federation + 7-Year Locked Immutable Blob WORM +
# 365-Day Log Analytics SIEM + FinOps USD 5,000 Resource-Group Budget Guardrail.
# =============================================================================

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = true
    }
  }
  subscription_id            = var.subscription_id
  tenant_id                  = var.entra_tenant_id
  skip_provider_registration = true
}

# -----------------------------------------------------------------------------
# Input Variables
# -----------------------------------------------------------------------------

variable "azure_region" {
  type        = string
  default     = "eastus2"
  description = "Azure region hosting the single-tenant design-partner enclave"
}

variable "subscription_id" {
  type        = string
  default     = "00000000-0000-0000-0000-000000000002"
  description = "Target Azure Subscription UUID for the isolated design-partner cell"
}

variable "entra_tenant_id" {
  type        = string
  default     = "00000000-0000-0000-0000-000000000001"
  description = "Microsoft Entra ID Tenant UUID governing RBAC, Key Vault, and AKS OIDC"
}

variable "partner_slug" {
  type        = string
  default     = "partneralpha"
  description = "Alphanumeric design-partner slug used for globally unique Key Vault/Storage names"

  validation {
    condition     = can(regex("^[a-z0-9]{3,16}$", var.partner_slug))
    error_message = "partner_slug must be 3-16 lowercase alphanumeric characters."
  }
}

variable "name_prefix" {
  type        = string
  default     = "aegis-partner-alpha"
  description = "Canonical resource prefix for the single-tenant Azure enclave"
}

variable "vnet_cidr" {
  type        = string
  default     = "10.242.0.0/16"
  description = "Isolated /16 IPv4 CIDR block for the zero-egress Azure VNet enclave"

  validation {
    condition     = can(cidrnetmask(var.vnet_cidr)) && var.vnet_cidr != "0.0.0.0/0" && endswith(var.vnet_cidr, "/16")
    error_message = "vnet_cidr must be a valid non-wildcard private /16 IPv4 CIDR block."
  }
}

variable "k8s_namespace" {
  type        = string
  default     = "aegis-system"
  description = "Kubernetes namespace hosting Aegis microservices for Entra Workload Identity"
}

variable "aks_admin_group_object_ids" {
  type        = list(string)
  default     = ["00000000-0000-0000-0000-000000000099"]
  description = "Entra ID PIM-eligible FIDO2 Break-Glass group Object IDs (zero standing members)"
}

variable "postgres_admin_login" {
  type        = string
  default     = "aegis_migrator"
  description = "DDL schema-owner bootstrap login (runtime pods use NOBYPASSRLS aegis_service_user)"
}

variable "postgres_admin_password" {
  type        = string
  sensitive   = true
  default     = "ReplaceViaKeyVaultOrTfvars_Aegis#2026!"
  description = "Bootstrap password for aegis_migrator; rotate into Key Vault immediately post-provision"
}

variable "monthly_budget_limit_usd" {
  type        = number
  default     = 5000
  description = "Monthly Azure Cost Management FinOps guardrail in USD"
}

variable "budget_start_date" {
  type        = string
  default     = "2026-01-01T00:00:00Z"
  description = "RFC3339 start timestamp (first of month) for the Resource Group FinOps budget"
}

variable "finops_alert_emails" {
  type        = list(string)
  default     = ["finops-alerts@aegis.internal", "secops-siem@aegis.internal"]
  description = "Notification recipients for FinOps 80%/100% budget alerts and SIEM pages"
}

locals {
  common_tags = {
    Platform   = "aegis-enterprise-ai"
    Enclave    = var.name_prefix
    Compliance = "SOC2-HIPAA-SEC17a4-ZeroEgress"
    ManagedBy  = "terraform"
  }

  aks_subnet_cidr         = cidrsubnet(var.vnet_cidr, 4, 0) # 10.242.0.0/20
  isolated_data_cidr      = cidrsubnet(var.vnet_cidr, 4, 4) # 10.242.64.0/20
  privatelink_subnet_cidr = cidrsubnet(var.vnet_cidr, 4, 8) # 10.242.128.0/20

  workload_identities = {
    sso_broker = {
      name               = "${var.name_prefix}-wi-sso-broker"
      service_account    = "aegis-sso-broker"
      federated_cred_key = "fed-sso-broker"
    }
    secure_rag = {
      name               = "${var.name_prefix}-wi-secure-rag"
      service_account    = "aegis-secure-rag"
      federated_cred_key = "fed-secure-rag"
    }
    pii_proxy = {
      name               = "${var.name_prefix}-wi-pii-proxy"
      service_account    = "aegis-pii-proxy"
      federated_cred_key = "fed-pii-proxy"
    }
    admin_control_plane = {
      name               = "${var.name_prefix}-wi-admin-control-plane"
      service_account    = "aegis-admin-control-plane"
      federated_cred_key = "fed-admin-control-plane"
    }
  }
}

# -----------------------------------------------------------------------------
# Resource Group & 365-Day Log Analytics SIEM Workspace
# -----------------------------------------------------------------------------

resource "azurerm_resource_group" "enclave" {
  name     = "rg-${var.name_prefix}-enclave"
  location = var.azure_region
  tags     = local.common_tags
}

resource "azurerm_log_analytics_workspace" "enclave_siem" {
  name                       = "${var.name_prefix}-law-siem"
  location                   = azurerm_resource_group.enclave.location
  resource_group_name        = azurerm_resource_group.enclave.name
  sku                        = "PerGB2018"
  retention_in_days          = 365
  internet_ingestion_enabled = false
  internet_query_enabled     = false
  tags                       = local.common_tags
}

# -----------------------------------------------------------------------------
# Zero-Egress Virtual Network (/16), 3 Subnets & Explicit Internet-Deny NSG
# (Zero Public IPs, Zero NAT Gateways, default_outbound_access_enabled = false)
# -----------------------------------------------------------------------------

resource "azurerm_virtual_network" "enclave" {
  name                = "${var.name_prefix}-zero-egress-vnet"
  location            = azurerm_resource_group.enclave.location
  resource_group_name = azurerm_resource_group.enclave.name
  address_space       = [var.vnet_cidr]
  tags                = local.common_tags
}

resource "azurerm_subnet" "aks_nodes" {
  name                            = "snet-aks-nodes"
  resource_group_name             = azurerm_resource_group.enclave.name
  virtual_network_name            = azurerm_virtual_network.enclave.name
  address_prefixes                = [local.aks_subnet_cidr]
  default_outbound_access_enabled = false
}

resource "azurerm_subnet" "isolated_data" {
  name                            = "snet-isolated-data"
  resource_group_name             = azurerm_resource_group.enclave.name
  virtual_network_name            = azurerm_virtual_network.enclave.name
  address_prefixes                = [local.isolated_data_cidr]
  default_outbound_access_enabled = false
}

resource "azurerm_subnet" "privatelink_endpoints" {
  name                              = "snet-privatelink-endpoints"
  resource_group_name               = azurerm_resource_group.enclave.name
  virtual_network_name              = azurerm_virtual_network.enclave.name
  address_prefixes                  = [local.privatelink_subnet_cidr]
  default_outbound_access_enabled   = false
  private_endpoint_network_policies = "Enabled"
}

resource "azurerm_network_security_group" "enclave_zero_egress" {
  name                = "${var.name_prefix}-zero-egress-nsg"
  location            = azurerm_resource_group.enclave.location
  resource_group_name = azurerm_resource_group.enclave.name
  tags                = local.common_tags

  security_rule {
    name                       = "AllowAksToPrivateLinkDataAndVaultInbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = local.aks_subnet_cidr
    source_port_range          = "*"
    destination_address_prefix = local.privatelink_subnet_cidr
    destination_port_ranges    = ["443", "5432", "6380"]
  }

  security_rule {
    name                       = "AllowAksToPrivateLinkOutbound"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = local.aks_subnet_cidr
    source_port_range          = "*"
    destination_address_prefix = local.privatelink_subnet_cidr
    destination_port_ranges    = ["443", "5432", "6380"]
  }

  security_rule {
    name                       = "AllowIntraVnetMeshAndControlPlane"
    priority                   = 110
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = var.vnet_cidr
    source_port_range          = "*"
    destination_address_prefix = "VirtualNetwork"
    destination_port_range     = "*"
  }

  security_rule {
    name                       = "DenyAllPublicInternetOutbound"
    priority                   = 200
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "Internet"
    destination_port_range     = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "aks_nodes" {
  subnet_id                 = azurerm_subnet.aks_nodes.id
  network_security_group_id = azurerm_network_security_group.enclave_zero_egress.id
}

resource "azurerm_subnet_network_security_group_association" "isolated_data" {
  subnet_id                 = azurerm_subnet.isolated_data.id
  network_security_group_id = azurerm_network_security_group.enclave_zero_egress.id
}

resource "azurerm_subnet_network_security_group_association" "privatelink_endpoints" {
  subnet_id                 = azurerm_subnet.privatelink_endpoints.id
  network_security_group_id = azurerm_network_security_group.enclave_zero_egress.id
}

# -----------------------------------------------------------------------------
# Key Vault Premium HSM KEK (Purge Protection, 90d Soft-Delete, Private-Only)
# -----------------------------------------------------------------------------

resource "azurerm_key_vault" "enclave" {
  name                          = "kv-aegis-${var.partner_slug}"
  location                      = azurerm_resource_group.enclave.location
  resource_group_name           = azurerm_resource_group.enclave.name
  tenant_id                     = var.entra_tenant_id
  sku_name                      = "premium"
  purge_protection_enabled      = true
  soft_delete_retention_days    = 90
  public_network_access_enabled = false
  enable_rbac_authorization     = true

  network_acls {
    bypass         = "AzureServices"
    default_action = "Deny"
  }

  tags = local.common_tags
}

resource "azurerm_key_vault_key" "enclave_kek" {
  name         = "${var.name_prefix}-enclave-kek"
  key_vault_id = azurerm_key_vault.enclave.id
  key_type     = "RSA-HSM"
  key_size     = 4096
  key_opts = [
    "decrypt",
    "encrypt",
    "sign",
    "unwrapKey",
    "verify",
    "wrapKey",
  ]

  rotation_policy {
    automatic {
      time_before_expiry = "P30D"
    }
    expire_after         = "P90D"
    notify_before_expiry = "P14D"
  }
}

# -----------------------------------------------------------------------------
# Private AKS Control Plane + System CPU Pool + Tainted NVIDIA T4 GPU Pool
# -----------------------------------------------------------------------------

resource "azurerm_user_assigned_identity" "aks_control_plane" {
  name                = "${var.name_prefix}-aks-cp-identity"
  location            = azurerm_resource_group.enclave.location
  resource_group_name = azurerm_resource_group.enclave.name
  tags                = local.common_tags
}

resource "azurerm_kubernetes_cluster" "aegis" {
  name                                = "${var.name_prefix}-aks"
  location                            = azurerm_resource_group.enclave.location
  resource_group_name                 = azurerm_resource_group.enclave.name
  dns_prefix_private_cluster          = "${var.name_prefix}-aks"
  kubernetes_version                  = "1.31"
  sku_tier                            = "Standard"
  private_cluster_enabled             = true
  private_cluster_public_fqdn_enabled = false
  oidc_issuer_enabled                 = true
  workload_identity_enabled           = true
  local_account_disabled              = true
  azure_policy_enabled                = true
  image_cleaner_enabled               = true

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.aks_control_plane.id]
  }

  azure_active_directory_role_based_access_control {
    tenant_id              = var.entra_tenant_id
    azure_rbac_enabled     = true
    admin_group_object_ids = var.aks_admin_group_object_ids
  }

  default_node_pool {
    name                        = "systemcpu"
    vm_size                     = "Standard_D8s_v5"
    vnet_subnet_id              = azurerm_subnet.aks_nodes.id
    zones                       = ["1", "2", "3"]
    auto_scaling_enabled        = true
    min_count                   = 2
    max_count                   = 8
    max_pods                    = 64
    os_disk_size_gb             = 128
    os_disk_type                = "Managed"
    temporary_name_for_rotation = "sysrotpool"
    node_labels = {
      "aegis.io/workload-tier" = "core-cpu"
    }
  }

  network_profile {
    network_plugin      = "azure"
    network_plugin_mode = "overlay"
    network_policy      = "calico"
    service_cidr        = "172.24.0.0/16"
    dns_service_ip      = "172.24.0.10"
  }

  oms_agent {
    log_analytics_workspace_id = azurerm_log_analytics_workspace.enclave_siem.id
  }

  key_vault_secrets_provider {
    secret_rotation_enabled  = true
    secret_rotation_interval = "2m"
  }

  tags = local.common_tags
}

resource "azurerm_kubernetes_cluster_node_pool" "vllm_t4_gpu" {
  name                  = "gput4pool"
  kubernetes_cluster_id = azurerm_kubernetes_cluster.aegis.id
  vm_size               = "Standard_NC8as_T4_v3"
  vnet_subnet_id        = azurerm_subnet.aks_nodes.id
  zones                 = ["1", "2"]
  auto_scaling_enabled  = true
  min_count             = 1
  max_count             = 4
  os_disk_size_gb       = 256
  os_disk_type          = "Managed"
  mode                  = "User"

  node_labels = {
    "aegis.io/accelerator" = "nvidia-t4"
  }

  node_taints = [
    "nvidia.com/gpu=present:NoSchedule",
  ]

  tags = local.common_tags
}

# -----------------------------------------------------------------------------
# Entra Workload Identity Federation (Scoped Per-Microservice Credentials)
# -----------------------------------------------------------------------------

resource "azurerm_user_assigned_identity" "aegis_workloads" {
  for_each            = local.workload_identities
  name                = each.value.name
  location            = azurerm_resource_group.enclave.location
  resource_group_name = azurerm_resource_group.enclave.name
  tags                = local.common_tags
}

resource "azurerm_federated_identity_credential" "aegis_workloads" {
  for_each            = local.workload_identities
  name                = each.value.federated_cred_key
  resource_group_name = azurerm_resource_group.enclave.name
  parent_id           = azurerm_user_assigned_identity.aegis_workloads[each.key].id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = azurerm_kubernetes_cluster.aegis.oidc_issuer_url
  subject             = "system:serviceaccount:${var.k8s_namespace}:${each.value.service_account}"
}

resource "azurerm_role_assignment" "sso_broker_kv_secrets" {
  scope                = azurerm_key_vault.enclave.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.aegis_workloads["sso_broker"].principal_id
}

resource "azurerm_role_assignment" "secure_rag_kv_secrets" {
  scope                = azurerm_key_vault.enclave.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.aegis_workloads["secure_rag"].principal_id
}

resource "azurerm_role_assignment" "pii_proxy_kv_crypto" {
  scope                = azurerm_key_vault_key.enclave_kek.resource_versionless_id
  role_definition_name = "Key Vault Crypto User"
  principal_id         = azurerm_user_assigned_identity.aegis_workloads["pii_proxy"].principal_id
}

resource "azurerm_role_assignment" "admin_control_plane_worm_writer" {
  scope                = azurerm_storage_container.worm_audit_archive.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.aegis_workloads["admin_control_plane"].principal_id
}

# -----------------------------------------------------------------------------
# Zone-Redundant PostgreSQL Flexible Server 16 (FORCE RLS, TLS-Only, 35d PITR)
# -----------------------------------------------------------------------------

resource "azurerm_postgresql_flexible_server" "postgres_rls" {
  name                          = "${var.name_prefix}-pg16-rls"
  resource_group_name           = azurerm_resource_group.enclave.name
  location                      = azurerm_resource_group.enclave.location
  version                       = "16"
  sku_name                      = "MO_Standard_E4ds_v5"
  storage_mb                    = 131072
  auto_grow_enabled             = true
  zone                          = "1"
  backup_retention_days         = 35
  geo_redundant_backup_enabled  = true
  public_network_access_enabled = false
  administrator_login           = var.postgres_admin_login
  administrator_password        = var.postgres_admin_password

  authentication {
    active_directory_auth_enabled = true
    password_auth_enabled         = true
    tenant_id                     = var.entra_tenant_id
  }

  high_availability {
    mode                      = "ZoneRedundant"
    standby_availability_zone = "2"
  }

  tags = local.common_tags
}

resource "azurerm_postgresql_flexible_server_configuration" "require_secure_transport" {
  name      = "require_secure_transport"
  server_id = azurerm_postgresql_flexible_server.postgres_rls.id
  value     = "ON"
}

resource "azurerm_postgresql_flexible_server_configuration" "ssl_min_protocol_version" {
  name      = "ssl_min_protocol_version"
  server_id = azurerm_postgresql_flexible_server.postgres_rls.id
  value     = "TLSv1.2"
}

resource "azurerm_postgresql_flexible_server_configuration" "log_connections" {
  name      = "log_connections"
  server_id = azurerm_postgresql_flexible_server.postgres_rls.id
  value     = "ON"
}

# -----------------------------------------------------------------------------
# Premium Multi-AZ Azure Cache for Redis (TLS 1.2+, Private-Only, `noeviction`)
# -----------------------------------------------------------------------------

resource "azurerm_redis_cache" "redis_revocation" {
  name                          = "${var.name_prefix}-redis-rev"
  location                      = azurerm_resource_group.enclave.location
  resource_group_name           = azurerm_resource_group.enclave.name
  capacity                      = 1
  family                        = "P"
  sku_name                      = "Premium"
  non_ssl_port_enabled          = false
  minimum_tls_version           = "1.2"
  public_network_access_enabled = false
  zones                         = ["1", "2", "3"]
  redis_version                 = "6"

  redis_configuration {
    maxmemory_policy                        = "noeviction"
    active_directory_authentication_enabled = true
  }

  tags = local.common_tags
}

# -----------------------------------------------------------------------------
# 7-Year SEC 17a-4 / HIPAA Immutable Blob Storage Account & WORM Container
# -----------------------------------------------------------------------------

resource "azurerm_storage_account" "worm_audit_archive" {
  name                            = "staegisworm${var.partner_slug}"
  resource_group_name             = azurerm_resource_group.enclave.name
  location                        = azurerm_resource_group.enclave.location
  account_tier                    = "Standard"
  account_replication_type        = "GZRS"
  account_kind                    = "StorageV2"
  https_traffic_only_enabled      = true
  min_tls_version                 = "TLS1_2"
  public_network_access_enabled   = false
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false

  blob_properties {
    versioning_enabled = true

    delete_retention_policy {
      days                     = 365
      permanent_delete_enabled = false
    }

    container_delete_retention_policy {
      days = 90
    }
  }

  immutability_policy {
    allow_protected_append_writes = true
    state                         = "Locked"
    period_since_creation_in_days = 2555
  }

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }

  tags = local.common_tags
}

resource "azurerm_storage_container" "worm_audit_archive" {
  name                  = "aegis-worm-audit-ledger"
  storage_account_id    = azurerm_storage_account.worm_audit_archive.id
  container_access_type = "private"
}

resource "azurerm_storage_management_policy" "worm_tiering_guard" {
  storage_account_id = azurerm_storage_account.worm_audit_archive.id

  rule {
    name    = "retain-worm-audit-ledger-7-years"
    enabled = true
    filters {
      prefix_match = ["aegis-worm-audit-ledger/"]
      blob_types   = ["blockBlob", "appendBlob"]
    }
    actions {
      base_blob {
        tier_to_cool_after_days_since_modification_greater_than    = 90
        tier_to_archive_after_days_since_modification_greater_than = 365
      }
    }
  }
}

# -----------------------------------------------------------------------------
# Private DNS Zones & Private Link Endpoints (postgresServer, redisCache, vault, blob)
# -----------------------------------------------------------------------------

locals {
  private_dns_zones = {
    postgres = "privatelink.postgres.database.azure.com"
    redis    = "privatelink.redis.cache.windows.net"
    vault    = "privatelink.vaultcore.azure.net"
    blob     = "privatelink.blob.core.windows.net"
  }
}

resource "azurerm_private_dns_zone" "enclave" {
  for_each            = local.private_dns_zones
  name                = each.value
  resource_group_name = azurerm_resource_group.enclave.name
  tags                = local.common_tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "enclave" {
  for_each              = azurerm_private_dns_zone.enclave
  name                  = "vnetlink-${each.key}"
  resource_group_name   = azurerm_resource_group.enclave.name
  private_dns_zone_name = each.value.name
  virtual_network_id    = azurerm_virtual_network.enclave.id
  registration_enabled  = false
}

resource "azurerm_private_endpoint" "postgres_server" {
  name                = "${var.name_prefix}-pe-postgres"
  location            = azurerm_resource_group.enclave.location
  resource_group_name = azurerm_resource_group.enclave.name
  subnet_id           = azurerm_subnet.privatelink_endpoints.id
  tags                = local.common_tags

  private_service_connection {
    name                           = "${var.name_prefix}-psc-postgres"
    private_connection_resource_id = azurerm_postgresql_flexible_server.postgres_rls.id
    is_manual_connection           = false
    subresource_names              = ["postgresqlServer"]
  }

  private_dns_zone_group {
    name                 = "postgres-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.enclave["postgres"].id]
  }
}

resource "azurerm_private_endpoint" "redis_cache" {
  name                = "${var.name_prefix}-pe-redis"
  location            = azurerm_resource_group.enclave.location
  resource_group_name = azurerm_resource_group.enclave.name
  subnet_id           = azurerm_subnet.privatelink_endpoints.id
  tags                = local.common_tags

  private_service_connection {
    name                           = "${var.name_prefix}-psc-redis"
    private_connection_resource_id = azurerm_redis_cache.redis_revocation.id
    is_manual_connection           = false
    subresource_names              = ["redisCache"]
  }

  private_dns_zone_group {
    name                 = "redis-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.enclave["redis"].id]
  }
}

resource "azurerm_private_endpoint" "key_vault" {
  name                = "${var.name_prefix}-pe-vault"
  location            = azurerm_resource_group.enclave.location
  resource_group_name = azurerm_resource_group.enclave.name
  subnet_id           = azurerm_subnet.privatelink_endpoints.id
  tags                = local.common_tags

  private_service_connection {
    name                           = "${var.name_prefix}-psc-vault"
    private_connection_resource_id = azurerm_key_vault.enclave.id
    is_manual_connection           = false
    subresource_names              = ["vault"]
  }

  private_dns_zone_group {
    name                 = "vault-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.enclave["vault"].id]
  }
}

resource "azurerm_private_endpoint" "worm_blob" {
  name                = "${var.name_prefix}-pe-blob"
  location            = azurerm_resource_group.enclave.location
  resource_group_name = azurerm_resource_group.enclave.name
  subnet_id           = azurerm_subnet.privatelink_endpoints.id
  tags                = local.common_tags

  private_service_connection {
    name                           = "${var.name_prefix}-psc-blob"
    private_connection_resource_id = azurerm_storage_account.worm_audit_archive.id
    is_manual_connection           = false
    subresource_names              = ["blob"]
  }

  private_dns_zone_group {
    name                 = "blob-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.enclave["blob"].id]
  }
}

# -----------------------------------------------------------------------------
# SIEM Activity Alerting & Monthly FinOps Consumption Budget Guardrail (USD 5,000)
# -----------------------------------------------------------------------------

resource "azurerm_monitor_action_group" "security_and_finops_alerts" {
  name                = "${var.name_prefix}-siem-finops-ag"
  resource_group_name = azurerm_resource_group.enclave.name
  short_name          = "aegissiem"

  dynamic "email_receiver" {
    for_each = toset(var.finops_alert_emails)
    content {
      name                    = replace(email_receiver.value, "@", "-at-")
      email_address           = email_receiver.value
      use_common_alert_schema = true
    }
  }

  tags = local.common_tags
}

resource "azurerm_consumption_budget_resource_group" "enclave_monthly_guardrail" {
  name              = "${var.name_prefix}-monthly-enclave-budget"
  resource_group_id = azurerm_resource_group.enclave.id
  amount            = var.monthly_budget_limit_usd
  time_grain        = "Monthly"

  time_period {
    start_date = var.budget_start_date
  }

  notification {
    enabled        = true
    threshold      = 80.0
    operator       = "GreaterThan"
    threshold_type = "Actual"
    contact_emails = var.finops_alert_emails
    contact_groups = [azurerm_monitor_action_group.security_and_finops_alerts.id]
  }

  notification {
    enabled        = true
    threshold      = 100.0
    operator       = "GreaterThan"
    threshold_type = "Forecasted"
    contact_emails = var.finops_alert_emails
    contact_groups = [azurerm_monitor_action_group.security_and_finops_alerts.id]
  }

  notification {
    enabled        = true
    threshold      = 100.0
    operator       = "GreaterThan"
    threshold_type = "Actual"
    contact_emails = var.finops_alert_emails
    contact_groups = [azurerm_monitor_action_group.security_and_finops_alerts.id]
  }
}

# -----------------------------------------------------------------------------
# Enclave Outputs
# -----------------------------------------------------------------------------

output "design_partner_azure_endpoints" {
  value = {
    resource_group_name  = azurerm_resource_group.enclave.name
    vnet_id              = azurerm_virtual_network.enclave.id
    aks_cluster_name     = azurerm_kubernetes_cluster.aegis.name
    aks_oidc_issuer_url  = azurerm_kubernetes_cluster.aegis.oidc_issuer_url
    gpu_node_pool_name   = azurerm_kubernetes_cluster_node_pool.vllm_t4_gpu.name
    postgres_fqdn        = azurerm_postgresql_flexible_server.postgres_rls.fqdn
    redis_hostname       = azurerm_redis_cache.redis_revocation.hostname
    key_vault_uri        = azurerm_key_vault.enclave.vault_uri
    worm_storage_account = azurerm_storage_account.worm_audit_archive.name
    worm_container_name  = azurerm_storage_container.worm_audit_archive.name
    log_analytics_id     = azurerm_log_analytics_workspace.enclave_siem.id
    workload_identity_client_ids = {
      for k, wi in azurerm_user_assigned_identity.aegis_workloads : k => wi.client_id
    }
  }
}
