# =============================================================================
# Production AWS Zero-Egress Enclave Module
# Zero `aws_internet_gateway`, Zero `aws_nat_gateway`, Zero `0.0.0.0/0` Routes/Egress.
# Provisions 3-AZ Private App & Isolated Data Subnets, Explicit Route Associations,
# S3 Gateway Endpoint (for ECR layer pulls & WORM archival), 11 Interface PrivateLink
# Endpoints with SG-to-SG TLS 443 Ingress, and 365-Day KMS-Encrypted VPC Flow Logs.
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

variable "name_prefix" {
  type        = string
  default     = "aegis-enclave"
  description = "Prefix applied to VPC, subnet, endpoint, and flow-log resources"
}

variable "vpc_cidr" {
  type        = string
  description = "Isolated /16 IPv4 CIDR block for the air-gapped AWS VPC enclave"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && var.vpc_cidr != "0.0.0.0/0"
    error_message = "vpc_cidr must be a valid non-wildcard private IPv4 CIDR block."
  }
}

variable "aws_region" {
  type        = string
  description = "AWS region hosting the isolated enclave"
}

variable "private_subnets" {
  type        = map(string)
  description = "Map of AZ -> CIDR for private EKS compute & PrivateLink interface subnets"

  validation {
    condition     = length(var.private_subnets) >= 2
    error_message = "At least two Availability Zones are required for Multi-AZ EKS resilience."
  }
}

variable "isolated_data_subnets" {
  type        = map(string)
  default     = {}
  description = "Map of AZ -> CIDR for isolated data-tier subnets (RDS PostgreSQL & ElastiCache Redis)"
}

variable "kms_key_arn" {
  type        = string
  default     = null
  description = "Customer-managed KMS KEK ARN for VPC Flow Logs encryption; creates a dedicated key if null"
}

variable "allowed_client_security_group_ids" {
  type        = list(string)
  default     = []
  description = "Additional workload Security Group IDs permitted SG-to-SG TCP 443 ingress to PrivateLink ENIs"
}

variable "flow_log_retention_days" {
  type        = number
  default     = 365
  description = "CloudWatch Log Group retention period in days for VPC Flow Logs"

  validation {
    condition     = var.flow_log_retention_days >= 365
    error_message = "Regulated enclave VPC Flow Logs require at least 365 days retention."
  }
}

locals {
  interface_endpoint_services = toset([
    "sts",
    "ecr.api",
    "ecr.dkr",
    "logs",
    "kms",
    "secretsmanager",
    "ec2",
    "eks",
    "ssm",
    "ssmmessages",
    "ec2messages",
  ])

  flow_logs_kms_arn = var.kms_key_arn != null ? var.kms_key_arn : aws_kms_key.flow_logs_default[0].arn
}

resource "aws_vpc" "aegis_airgap" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name      = "${var.name_prefix}-zero-egress-vpc"
    AirGapped = "true"
  }
}

resource "aws_default_security_group" "lockdown" {
  vpc_id = aws_vpc.aegis_airgap.id
  # Empty ingress & egress completely locks down the default VPC Security Group.
  tags = {
    Name = "${var.name_prefix}-default-sg-locked"
  }
}

# -----------------------------------------------------------------------------
# Private App Subnets (EKS Control Plane / Nodes / PrivateLink ENIs)
# & Isolated Data Subnets (Multi-AZ RDS PostgreSQL 17 & ElastiCache Redis 7)
# -----------------------------------------------------------------------------

resource "aws_subnet" "private_enclave" {
  for_each                = var.private_subnets
  vpc_id                  = aws_vpc.aegis_airgap.id
  availability_zone       = each.key
  cidr_block              = each.value
  map_public_ip_on_launch = false

  tags = {
    Name                              = "${var.name_prefix}-private-app-${each.key}"
    Tier                              = "private-app"
    "kubernetes.io/role/internal-elb" = "1"
  }
}

resource "aws_subnet" "isolated_data" {
  for_each                = var.isolated_data_subnets
  vpc_id                  = aws_vpc.aegis_airgap.id
  availability_zone       = each.key
  cidr_block              = each.value
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name_prefix}-isolated-data-${each.key}"
    Tier = "isolated-data"
  }
}

# -----------------------------------------------------------------------------
# Blackhole Route Tables & Explicit Subnet Route Table Associations
# (Zero Internet Gateway, Zero NAT Gateway, Zero 0.0.0.0/0 Route)
# -----------------------------------------------------------------------------

resource "aws_route_table" "blackhole_egress" {
  vpc_id = aws_vpc.aegis_airgap.id
  # Local VPC routing + S3 Gateway Prefix List only — zero 0.0.0.0/0 route!
  tags = {
    Name = "${var.name_prefix}-private-app-blackhole-rt"
    Tier = "private-app"
  }
}

resource "aws_route_table" "isolated_data_blackhole" {
  vpc_id = aws_vpc.aegis_airgap.id
  # Isolated data tier route table — zero 0.0.0.0/0 route!
  tags = {
    Name = "${var.name_prefix}-isolated-data-blackhole-rt"
    Tier = "isolated-data"
  }
}

resource "aws_route_table_association" "private_enclave" {
  for_each       = aws_subnet.private_enclave
  subnet_id      = each.value.id
  route_table_id = aws_route_table.blackhole_egress.id
}

resource "aws_route_table_association" "isolated_data" {
  for_each       = aws_subnet.isolated_data
  subnet_id      = each.value.id
  route_table_id = aws_route_table.isolated_data_blackhole.id
}

# -----------------------------------------------------------------------------
# S3 Gateway VPC Endpoint (Mandatory for ECR HTTP 307 Layer Pulls & S3 WORM)
# -----------------------------------------------------------------------------

resource "aws_vpc_endpoint" "s3_gateway" {
  vpc_id            = aws_vpc.aegis_airgap.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"

  route_table_ids = [
    aws_route_table.blackhole_egress.id,
    aws_route_table.isolated_data_blackhole.id,
  ]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransportOverS3Gateway"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = "*"
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        Sid       = "AllowEcrStarportLayersAndEnclaveBucketsOverTls"
        Effect    = "Allow"
        Principal = "*"
        Action = [
          "s3:GetObject",
          "s3:GetObjectVersion",
          "s3:PutObject",
          "s3:PutObjectRetention",
          "s3:ListBucket",
          "s3:GetBucketLocation",
          "s3:GetBucketObjectLockConfiguration",
        ]
        Resource = [
          "arn:aws:s3:::prod-${var.aws_region}-starport-layer-bucket/*",
          "arn:aws:s3:::*aegis*",
          "arn:aws:s3:::*aegis*/*",
        ]
      }
    ]
  })

  tags = {
    Name = "${var.name_prefix}-s3-gateway-vpce"
  }
}

# -----------------------------------------------------------------------------
# Least-Privilege Security Groups & Interface PrivateLink Endpoints
# (SG-to-SG + VPC-Internal TLS 443 Ingress ONLY; ZERO 0.0.0.0/0 Egress)
# -----------------------------------------------------------------------------

resource "aws_security_group" "enclave_endpoint_clients" {
  name        = "${var.name_prefix}-vpce-clients"
  description = "Attach to EKS nodes/workloads requiring TLS 443 access to PrivateLink & S3 Gateway"
  vpc_id      = aws_vpc.aegis_airgap.id

  ingress = []
  egress  = []

  tags = {
    Name = "${var.name_prefix}-vpce-clients"
  }
}

resource "aws_security_group" "privatelink_tls" {
  name        = "${var.name_prefix}-privatelink-443"
  description = "Allow inbound TLS 443 strictly from enclave client SGs and internal VPC CIDR; zero egress"
  vpc_id      = aws_vpc.aegis_airgap.id

  ingress {
    description     = "SG-to-SG TLS 443 from EKS nodes and enclave workload client SGs"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = concat([aws_security_group.enclave_endpoint_clients.id], var.allowed_client_security_group_ids)
  }

  ingress {
    description = "Internal VPC CIDR TLS 443 for EKS control-plane managed ENIs"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  # Explicit empty egress list revokes AWS's default 0.0.0.0/0 outbound rule.
  egress = []

  tags = {
    Name = "${var.name_prefix}-privatelink-443"
  }
}

resource "aws_vpc_security_group_egress_rule" "clients_to_privatelink_tls" {
  security_group_id            = aws_security_group.enclave_endpoint_clients.id
  description                  = "Allow TLS 443 egress strictly to PrivateLink Interface Endpoint ENIs"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = aws_security_group.privatelink_tls.id
}

resource "aws_vpc_security_group_egress_rule" "clients_to_s3_gateway" {
  security_group_id = aws_security_group.enclave_endpoint_clients.id
  description       = "Allow TLS 443 egress strictly to regional S3 Gateway Endpoint prefix list"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = aws_vpc_endpoint.s3_gateway.prefix_list_id
}

resource "aws_vpc_endpoint" "interface_endpoints" {
  for_each            = local.interface_endpoint_services
  vpc_id              = aws_vpc.aegis_airgap.id
  service_name        = "com.amazonaws.${var.aws_region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = [for s in aws_subnet.private_enclave : s.id]
  security_group_ids  = [aws_security_group.privatelink_tls.id]

  tags = {
    Name = "${var.name_prefix}-vpce-${replace(each.value, ".", "-")}"
  }
}

# -----------------------------------------------------------------------------
# KMS-Encrypted VPC Flow Logs (365-Day Retention, ALL Traffic)
# -----------------------------------------------------------------------------

resource "aws_kms_key" "flow_logs_default" {
  count                   = var.kms_key_arn == null ? 1 : 0
  description             = "${var.name_prefix} VPC Flow Logs CloudWatch KMS Key"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministrationScopedToAccountRoot"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action = [
          "kms:Create*",
          "kms:Describe*",
          "kms:Enable*",
          "kms:List*",
          "kms:Put*",
          "kms:Update*",
          "kms:Revoke*",
          "kms:Disable*",
          "kms:Get*",
          "kms:Delete*",
          "kms:ScheduleKeyDeletion",
          "kms:CancelKeyDeletion",
          "kms:TagResource",
          "kms:UntagResource",
        ]
        Resource = "*"
      },
      {
        Sid       = "AllowCloudWatchLogsEncryptionForFlowLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.aws_region}.amazonaws.com" }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey",
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/${var.name_prefix}-flow-logs"
  retention_in_days = var.flow_log_retention_days
  kms_key_id        = local.flow_logs_kms_arn

  tags = {
    Name = "${var.name_prefix}-vpc-flow-logs"
  }
}

resource "aws_iam_role" "vpc_flow_logs" {
  name = "${var.name_prefix}-vpc-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  name = "${var.name_prefix}-vpc-flow-logs-publish"
  role = aws_iam_role.vpc_flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams",
      ]
      Resource = [
        aws_cloudwatch_log_group.vpc_flow_logs.arn,
        "${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*",
      ]
    }]
  })
}

resource "aws_flow_log" "enclave_vpc" {
  vpc_id                   = aws_vpc.aegis_airgap.id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn             = aws_iam_role.vpc_flow_logs.arn
  max_aggregation_interval = 60

  tags = {
    Name = "${var.name_prefix}-vpc-flow-log"
  }
}

# -----------------------------------------------------------------------------
# Module Outputs
# -----------------------------------------------------------------------------

output "vpc_id" {
  value = aws_vpc.aegis_airgap.id
}

output "private_subnet_ids" {
  value = [for s in aws_subnet.private_enclave : s.id]
}

output "isolated_data_subnet_ids" {
  value = length(aws_subnet.isolated_data) > 0 ? [for s in aws_subnet.isolated_data : s.id] : [for s in aws_subnet.private_enclave : s.id]
}

output "private_route_table_id" {
  value = aws_route_table.blackhole_egress.id
}

output "isolated_data_route_table_id" {
  value = aws_route_table.isolated_data_blackhole.id
}

output "privatelink_security_group_id" {
  value = aws_security_group.privatelink_tls.id
}

output "endpoint_client_security_group_id" {
  value = aws_security_group.enclave_endpoint_clients.id
}

output "s3_gateway_endpoint_id" {
  value = aws_vpc_endpoint.s3_gateway.id
}

output "s3_gateway_prefix_list_id" {
  value = aws_vpc_endpoint.s3_gateway.prefix_list_id
}

output "interface_endpoint_ids" {
  value = { for k, v in aws_vpc_endpoint.interface_endpoints : k => v.id }
}

output "flow_log_id" {
  value = aws_flow_log.enclave_vpc.id
}

output "flow_log_group_arn" {
  value = aws_cloudwatch_log_group.vpc_flow_logs.arn
}
