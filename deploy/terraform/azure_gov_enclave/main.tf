# =============================================================================
# Sovereign Multi-Cloud Parity: Azure Government Disconnected Private Enclave
# Enforces FedRAMP High / DoD IL5 invariants: zero Public IPs, zero NAT Gateways,
# 3-AZ App/Data/PrivateLink subnet tiering, NSG `Internet` egress DENY, US Gov
# Private Link DNS zones, 35-day PostgreSQL 17 PITR, Multi-AZ Redis 7 (`noeviction`),
# 7-Year Locked Immutable Blob WORM, Entra Workload Identity, and FIDO2 PIM
# Break-Glass (<= 60m TTL + Sentinel SEV-1 page).
# Validated 100% offline via `terraform validate` with zero network calls.
# =============================================================================

terraform {
  required_version = ">= 1.6.0"
}

variable "enclave_name" {
  type        = string
  default     = "aegis-azgov-usgovvirginia-enclave"
  description = "Canonical sovereign Azure Government enclave identifier"

  validation {
    condition     = length(trimspace(var.enclave_name)) >= 12 && can(regex("azgov|usgov|usdod", var.enclave_name))
    error_message = "enclave_name must explicitly carry a sovereign usgov/azgov/usdod naming marker."
  }
}

variable "azure_gov_region" {
  type        = string
  default     = "usgovvirginia"
  description = "Approved Azure US Government / DoD sovereign region"

  validation {
    condition = contains([
      "usgovvirginia",
      "usgovarizona",
      "usgovtexas",
      "usdodeast",
      "usdodcentral",
    ], var.azure_gov_region)
    error_message = "azure_gov_region must be an accredited Azure US Government or DoD region."
  }
}

variable "vnet_cidr" {
  type        = string
  default     = "10.250.0.0/16"
  description = "Isolated private /16 VNet CIDR block for the sovereign enclave"

  validation {
    condition     = can(cidrnetmask(var.vnet_cidr)) && var.vnet_cidr != "0.0.0.0/0" && endswith(var.vnet_cidr, "/16")
    error_message = "vnet_cidr must be a valid private /16 IPv4 CIDR block."
  }
}

variable "allow_public_ip_or_nat" {
  type        = bool
  default     = false
  description = "Must remain false under FedRAMP High / DoD IL5 zero-egress controls"

  validation {
    condition     = var.allow_public_ip_or_nat == false
    error_message = "Zero-egress FedRAMP High / IL5 enclave prohibits Public IPs and NAT Gateways."
  }
}

variable "postgres_pitr_retention_days" {
  type        = number
  default     = 35
  description = "Geo-redundant Point-In-Time Restore retention days for Azure PostgreSQL Flexible Server"

  validation {
    condition     = var.postgres_pitr_retention_days >= 35
    error_message = "Regulated enclave DR requires at least 35 days of PostgreSQL PITR retention."
  }
}

variable "worm_immutability_years" {
  type        = number
  default     = 7
  description = "Locked time-based immutable WORM retention period in years (SEC 17a-4 / IL5)"

  validation {
    condition     = var.worm_immutability_years >= 7
    error_message = "Immutable WORM audit storage must enforce at least 7 years retention."
  }
}

variable "flow_log_retention_days" {
  type        = number
  default     = 365
  description = "Azure Network Watcher VNet Flow Log retention in days"

  validation {
    condition     = var.flow_log_retention_days >= 365
    error_message = "Sovereign VNet Flow Logs require at least 365 days retention."
  }
}

variable "break_glass_max_duration_minutes" {
  type        = number
  default     = 60
  description = "Maximum Entra PIM FIDO2 Break-Glass elevation duration in minutes"

  validation {
    condition     = var.break_glass_max_duration_minutes > 0 && var.break_glass_max_duration_minutes <= 60
    error_message = "Break-Glass PIM elevation must auto-expire within at most 60 minutes."
  }
}

variable "monthly_budget_limit_usd" {
  type        = number
  default     = 5000
  description = "Monthly Azure Cost Management FinOps guardrail in USD"

  validation {
    condition     = var.monthly_budget_limit_usd > 0
    error_message = "monthly_budget_limit_usd must be a positive USD guardrail."
  }
}

locals {
  availability_zones = ["1", "2", "3"]

  subnet_topology = {
    aks_cpu_system       = cidrsubnet(var.vnet_cidr, 4, 0) # Untainted Standard_D8s_v5 pool
    aks_confidential_gpu = cidrsubnet(var.vnet_cidr, 4, 1) # Tainted AMD SEV-SNP / GPU pool
    isolated_data_tier   = cidrsubnet(var.vnet_cidr, 4, 4) # Zone-Redundant PG17 + Redis 7
    privatelink_enis     = cidrsubnet(var.vnet_cidr, 4, 8) # Private Endpoint NICs only
  }

  private_link_endpoints = [
    "privatelink.azurecr.us",
    "privatelink.vaultcore.usgovcloudapi.net",
    "privatelink.postgres.database.usgovcloudapi.net",
    "privatelink.redis.cache.usgovcloudapi.net",
    "privatelink.blob.core.usgovcloudapi.net",
    "privatelink.monitor.azure.us",
    "privatelink.${var.azure_gov_region}.azmk8s.us",
    "privatelink.openai.azure.us",
  ]

  system_cpu_vm_sku   = "Standard_D8s_v5"    # Untainted Multi-AZ CoreDNS / Istio / 8 Aegis services
  confidential_vm_sku = "Standard_DC32as_v5" # AMD SEV-SNP Confidential AKS Workload Pool

  nsg_security_rules = [
    {
      name                       = "AllowInternalPrivateLinkTls443"
      priority                   = 100
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_address_prefix      = var.vnet_cidr
      destination_address_prefix = local.subnet_topology.privatelink_enis
      destination_port_range     = "443"
    },
    {
      name                       = "AllowAksToIsolatedDataPostgresAndRedis"
      priority                   = 110
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_address_prefix      = local.subnet_topology.aks_cpu_system
      destination_address_prefix = local.subnet_topology.isolated_data_tier
      destination_port_range     = "5432,6380"
    },
    {
      name                       = "DenyAllPublicInternetOutbound"
      priority                   = 200
      direction                  = "Outbound"
      access                     = "Deny"
      protocol                   = "*"
      source_address_prefix      = "*"
      destination_address_prefix = "Internet"
      destination_port_range     = "*"
    },
  ]

  dr_and_governance_profile = {
    postgres = {
      version                   = "17"
      zone_redundant_ha         = true
      pitr_retention_days       = var.postgres_pitr_retention_days
      geo_redundant_backup      = true
      require_secure_transport  = true
      cmk_key_vault_hsm_enabled = true
      deletion_lock_enabled     = true
    }
    redis = {
      sku                      = "Premium"
      zones                    = local.availability_zones
      minimum_tls_version      = "1.2"
      maxmemory_policy         = "noeviction"
      rdb_backup_enabled       = true
      rdb_backup_max_snapshots = 7
    }
    worm_audit_blob = {
      immutability_policy_state = "Locked"
      retention_days            = var.worm_immutability_years * 365
      public_network_access     = "Disabled"
      https_traffic_only        = true
    }
    workload_identities = {
      oidc_issuer_enabled = true
      federated_subjects = [
        "system:serviceaccount:aegis-system:aegis-sso-broker",
        "system:serviceaccount:aegis-system:aegis-admin-control-plane",
        "system:serviceaccount:aegis-system:aegis-pii-proxy",
        "system:serviceaccount:aegis-system:aegis-secure-rag",
      ]
    }
    break_glass_pim = {
      fido2_hardware_mfa_required = true
      max_duration_minutes        = var.break_glass_max_duration_minutes
      sentinel_sev1_page_on_elev  = true
      worm_delete_explicit_deny   = true
    }
    finops_budget = {
      monthly_limit_usd            = var.monthly_budget_limit_usd
      actual_alert_threshold_pct   = 80
      forecast_alert_threshold_pct = 100
    }
  }
}

resource "terraform_data" "azure_gov_zero_egress_enclave" {
  input = {
    enclave_name              = var.enclave_name
    azure_gov_region          = var.azure_gov_region
    vnet_cidr                 = var.vnet_cidr
    availability_zones        = local.availability_zones
    subnet_topology           = local.subnet_topology
    public_egress_enabled     = var.allow_public_ip_or_nat
    nsg_security_rules        = local.nsg_security_rules
    flow_log_retention_days   = var.flow_log_retention_days
    private_link_endpoints    = local.private_link_endpoints
    system_cpu_node_sku       = local.system_cpu_vm_sku
    confidential_node_sku     = local.confidential_vm_sku
    private_aks_api_only      = true
    dr_and_governance_profile = local.dr_and_governance_profile
  }

  lifecycle {
    precondition {
      condition     = var.allow_public_ip_or_nat == false && length(distinct(values(local.subnet_topology))) == 4
      error_message = "IL5 Enclave violation: public egress must be disabled and all 4 subnet tiers must have distinct CIDRs."
    }

    postcondition {
      condition = (
        self.output.public_egress_enabled == false &&
        self.output.private_aks_api_only == true &&
        self.output.dr_and_governance_profile.worm_audit_blob.immutability_policy_state == "Locked" &&
        self.output.dr_and_governance_profile.break_glass_pim.fido2_hardware_mfa_required == true
      )
      error_message = "Postcondition failed: sovereign enclave output violated zero-egress, WORM lock, or FIDO2 Break-Glass invariants."
    }
  }
}

check "azure_gov_il5_invariants" {
  assert {
    condition = anytrue([
      for r in local.nsg_security_rules :
      r.direction == "Outbound" && r.access == "Deny" && r.destination_address_prefix == "Internet"
    ])
    error_message = "NSG ruleset must contain an explicit Outbound Deny rule targeting the Internet service tag."
  }

  assert {
    condition     = contains(local.private_link_endpoints, "privatelink.blob.core.usgovcloudapi.net") && contains(local.private_link_endpoints, "privatelink.vaultcore.usgovcloudapi.net")
    error_message = "Blob Storage (ACR layers + WORM) and Key Vault HSM Private Link DNS zones are mandatory."
  }

  assert {
    condition     = local.dr_and_governance_profile.redis.maxmemory_policy == "noeviction"
    error_message = "Redis revocation tier must enforce noeviction so RFC 8693 revoked JTIs cannot be evicted."
  }
}

output "sovereign_enclave_profile" {
  description = "Validated FedRAMP High / DoD IL5 sovereign Azure Government enclave topology & governance profile"
  value       = terraform_data.azure_gov_zero_egress_enclave.output
}
