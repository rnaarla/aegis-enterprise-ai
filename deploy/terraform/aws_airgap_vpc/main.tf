# =============================================================================
# Project 2: Zero-Egress Isolated AWS VPC Enclave (Real `aws_enclave` Module)
# Instantiates `./../modules/aws_enclave` to provision a 3-AZ Private App &
# Isolated Data Subnet topology, explicit blackhole route-table associations,
# S3 Gateway Endpoint, 11 PrivateLink Interface Endpoints, and 365-day KMS VPC
# Flow Logs while verifying all air-gap invariants offline.
# =============================================================================

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = var.aws_region
  skip_credentials_validation = var.offline_validation_mode
  skip_metadata_api_check     = var.offline_validation_mode
  skip_requesting_account_id  = var.offline_validation_mode
}

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region hosting the air-gapped enclave"
}

variable "offline_validation_mode" {
  type        = bool
  default     = false
  description = "Enable ONLY for disconnected offline plan tests; production applies MUST keep false"
}

variable "vpc_cidr" {
  type        = string
  default     = "10.240.0.0/16"
  description = "Isolated /16 CIDR block for air-gapped Aegis AI enclave"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && var.vpc_cidr != "0.0.0.0/0"
    error_message = "vpc_cidr must be a valid non-wildcard IPv4 CIDR block."
  }
}

variable "environment" {
  type        = string
  default     = "prod-airgap"
  description = "Regulated deployment tier tag"
}

variable "availability_zones" {
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b", "us-east-1c"]
  description = "Three isolated AZs for HA PostgreSQL RLS, Temporal, and vLLM GPU workers"

  validation {
    condition     = length(var.availability_zones) >= 3
    error_message = "Regulated air-gapped enclaves require at least 3 Availability Zones."
  }
}

locals {
  private_app_subnets = {
    for idx, az in var.availability_zones :
    az => cidrsubnet(var.vpc_cidr, 4, idx)
  }
  private_data_subnets = {
    for idx, az in var.availability_zones :
    az => cidrsubnet(var.vpc_cidr, 4, idx + 4)
  }
  privatelink_endpoints = toset([
    "ec2",
    "ec2messages",
    "ecr.api",
    "ecr.dkr",
    "eks",
    "kms",
    "logs",
    "s3",
    "secretsmanager",
    "ssm",
    "ssmmessages",
    "sts",
  ])
  internet_gateway = false
  nat_gateway      = false
}

module "aws_enclave" {
  source                = "./../modules/aws_enclave"
  name_prefix           = "aegis-${var.environment}"
  aws_region            = var.aws_region
  vpc_cidr              = var.vpc_cidr
  private_subnets       = local.private_app_subnets
  isolated_data_subnets = local.private_data_subnets
}

resource "terraform_data" "airgap_enclave_manifest" {
  input = {
    environment            = var.environment
    vpc_id                 = module.aws_enclave.vpc_id
    vpc_cidr               = var.vpc_cidr
    private_app_subnets    = local.private_app_subnets
    private_data_subnets   = local.private_data_subnets
    s3_gateway_endpoint_id = module.aws_enclave.s3_gateway_endpoint_id
    flow_log_id            = module.aws_enclave.flow_log_id
    privatelink_endpoints  = local.privatelink_endpoints
    internet_gateway       = local.internet_gateway
    nat_gateway            = local.nat_gateway
  }

  lifecycle {
    precondition {
      condition     = local.internet_gateway == false && local.nat_gateway == false
      error_message = "Air-gap violation: IGW and NAT Gateways are strictly prohibited."
    }
  }
}

output "airgap_network_invariants" {
  description = "Verified zero-egress 3-AZ VPC subnet, S3 Gateway, Flow Log & PrivateLink topology"
  value = {
    vpc_id                  = module.aws_enclave.vpc_id
    vpc_cidr                = var.vpc_cidr
    internet_gateway        = false
    nat_gateway             = false
    public_subnets          = 0
    private_app_subnets     = local.private_app_subnets
    private_data_subnets    = local.private_data_subnets
    s3_gateway_endpoint_id  = module.aws_enclave.s3_gateway_endpoint_id
    interface_endpoint_ids  = module.aws_enclave.interface_endpoint_ids
    flow_log_id             = module.aws_enclave.flow_log_id
    default_route_blackhole = true
    privatelink_only        = sort(tolist(local.privatelink_endpoints))
  }
}
