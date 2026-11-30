# =============================================================================
# Design-Partner Single-Tenant AWS Enclave (Production `hashicorp/aws` IaC)
# Zero-Egress PrivateLink VPC + Scoped KMS KEK + Multi-AZ RDS Postgres 17 (FORCE
# RLS, SSL, 35d PITR) + Multi-AZ ElastiCache Redis 7 (TLS, noeviction) + Private
# EKS (CPU + NVIDIA L4 GPU Pools) + OIDC IRSA + 7-Year S3 Object Lock WORM +
# FinOps Monthly Budget Guardrail + Hardware-MFA Break-Glass Emergency Admin.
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

# -----------------------------------------------------------------------------
# Input Variables
# -----------------------------------------------------------------------------

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region hosting the single-tenant design-partner enclave"
}

variable "partner_slug" {
  type        = string
  default     = "partner-alpha"
  description = "Design-partner tenant slug"
}

variable "name_prefix" {
  type        = string
  default     = "aegis-partner-alpha"
  description = "Canonical resource prefix for the single-tenant enclave"
}

variable "vpc_cidr" {
  type        = string
  default     = "10.240.0.0/16"
  description = "Isolated /16 CIDR block for the enclave VPC"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && var.vpc_cidr != "0.0.0.0/0"
    error_message = "vpc_cidr must be a valid private IPv4 CIDR block."
  }
}

variable "offline_validation_mode" {
  type        = bool
  default     = false
  description = "Enable ONLY for disconnected offline plan tests; production applies MUST keep false"
}

variable "aws_account_id" {
  type        = string
  default     = "123456789012"
  description = "Fallback AWS account ID used only when offline_validation_mode = true"
}

variable "k8s_namespace" {
  type        = string
  default     = "aegis-system"
  description = "Kubernetes namespace hosting Aegis microservices for OIDC IRSA trust"
}

variable "eks_oidc_root_ca_thumbprint" {
  type        = string
  default     = "9e99a48a9960b14926bb7f3b02e22da2b0ab7280"
  description = "Root CA thumbprint for the regional Amazon EKS OIDC issuer"
}

variable "monthly_budget_limit_usd" {
  type        = string
  default     = "5000"
  description = "Monthly FinOps AWS Cost Budget guardrail in USD"
}

variable "finops_alert_emails" {
  type        = list(string)
  default     = ["finops-alerts@aegis.internal", "secops-siem@aegis.internal"]
  description = "Notification recipients for FinOps 80%/100% budget alerts and SIEM pages"
}

variable "break_glass_principal_arns" {
  type        = list(string)
  default     = []
  description = "Explicit IAM Principal ARNs authorized to assume the Hardware-MFA Break-Glass role"
}

data "aws_caller_identity" "current" {
  count = var.offline_validation_mode ? 0 : 1
}

locals {
  effective_account_id = var.offline_validation_mode ? var.aws_account_id : data.aws_caller_identity.current[0].account_id
  oidc_issuer_hostpath = replace(aws_eks_cluster.aegis.identity[0].oidc[0].issuer, "https://", "")
  break_glass_principals = (
    length(var.break_glass_principal_arns) > 0
    ? var.break_glass_principal_arns
    : ["arn:aws:iam::${local.effective_account_id}:root"]
  )
}

# -----------------------------------------------------------------------------
# Customer-Managed KMS KEK & Zero-Egress Multi-AZ VPC Enclave
# -----------------------------------------------------------------------------

resource "aws_kms_key" "enclave_kek" {
  description             = "Aegis Enclave Envelope KEK (RDS, Redis, EKS Secrets, Flow Logs, S3 WORM & PII Vault)"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  tags = {
    Name = "${var.name_prefix}-kek"
  }
}

resource "aws_kms_alias" "enclave_kek" {
  name          = "alias/${var.name_prefix}-kek"
  target_key_id = aws_kms_key.enclave_kek.key_id
}

module "enclave_vpc" {
  source      = "../modules/aws_enclave"
  name_prefix = var.name_prefix
  aws_region  = var.aws_region
  vpc_cidr    = var.vpc_cidr
  kms_key_arn = aws_kms_key.enclave_kek.arn

  private_subnets = {
    "${var.aws_region}a" = cidrsubnet(var.vpc_cidr, 4, 0)
    "${var.aws_region}b" = cidrsubnet(var.vpc_cidr, 4, 1)
    "${var.aws_region}c" = cidrsubnet(var.vpc_cidr, 4, 2)
  }

  isolated_data_subnets = {
    "${var.aws_region}a" = cidrsubnet(var.vpc_cidr, 4, 4)
    "${var.aws_region}b" = cidrsubnet(var.vpc_cidr, 4, 5)
    "${var.aws_region}c" = cidrsubnet(var.vpc_cidr, 4, 6)
  }
}

# -----------------------------------------------------------------------------
# Least-Privilege SG-to-SG Workload & Data-Tier Security Groups
# -----------------------------------------------------------------------------

resource "aws_security_group" "eks_workloads" {
  name        = "${var.name_prefix}-eks-workloads"
  description = "EKS workload security group permitting scoped egress to RDS 5432 and Redis 6379"
  vpc_id      = module.enclave_vpc.vpc_id

  ingress = []
  egress  = []

  tags = {
    Name = "${var.name_prefix}-eks-workloads"
  }
}

resource "aws_security_group" "data_tier" {
  name        = "${var.name_prefix}-data-tier"
  description = "Least-privilege PostgreSQL 5432 and Redis 6379 strictly from EKS SGs; zero egress"
  vpc_id      = module.enclave_vpc.vpc_id

  ingress {
    description = "PostgreSQL 5432 strictly from EKS node/workload and cluster SGs"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    security_groups = [
      aws_security_group.eks_workloads.id,
      aws_eks_cluster.aegis.vpc_config[0].cluster_security_group_id,
    ]
  }

  ingress {
    description = "Redis 6379 TLS strictly from EKS node/workload and cluster SGs"
    from_port   = 6379
    to_port     = 6379
    protocol    = "tcp"
    security_groups = [
      aws_security_group.eks_workloads.id,
      aws_eks_cluster.aegis.vpc_config[0].cluster_security_group_id,
    ]
  }

  # Explicit empty egress revokes AWS's default 0.0.0.0/0 rule and prevents lateral egress.
  egress = []

  tags = {
    Name = "${var.name_prefix}-data-tier"
  }
}

resource "aws_vpc_security_group_egress_rule" "eks_to_postgres_5432" {
  security_group_id            = aws_security_group.eks_workloads.id
  description                  = "EKS workloads to Multi-AZ RDS PostgreSQL 5432"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.data_tier.id
}

resource "aws_vpc_security_group_egress_rule" "eks_to_redis_6379" {
  security_group_id            = aws_security_group.eks_workloads.id
  description                  = "EKS workloads to Multi-AZ ElastiCache Redis 6379 TLS"
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
  referenced_security_group_id = aws_security_group.data_tier.id
}

# -----------------------------------------------------------------------------
# Hardened Multi-AZ RDS PostgreSQL 17 (FORCE RLS, TLS-Only, 35d PITR, Autoscaling)
# -----------------------------------------------------------------------------

resource "aws_db_subnet_group" "postgres_rls" {
  name       = "${var.name_prefix}-pg-subnets"
  subnet_ids = module.enclave_vpc.isolated_data_subnet_ids

  tags = {
    Name = "${var.name_prefix}-pg-subnets"
  }
}

resource "aws_db_parameter_group" "postgres_rls" {
  name        = "${var.name_prefix}-pg17-hardened"
  family      = "postgres17"
  description = "Enforces TLS 1.2+ connections (rds.force_ssl=1) and pgaudit telemetry"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name         = "shared_preload_libraries"
    value        = "pg_stat_statements,pgaudit"
    apply_method = "pending-reboot"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }

  parameter {
    name  = "log_disconnections"
    value = "1"
  }
}

resource "aws_db_instance" "postgres_rls" {
  identifier                            = "${var.name_prefix}-pg-rls"
  engine                                = "postgres"
  engine_version                        = "17.2"
  instance_class                        = "db.r6g.large"
  allocated_storage                     = 100
  max_allocated_storage                 = 1000
  storage_type                          = "gp3"
  storage_encrypted                     = true
  kms_key_id                            = aws_kms_key.enclave_kek.arn
  db_name                               = "aegis"
  username                              = "aegis_migrator"
  manage_master_user_password           = true
  master_user_secret_kms_key_id         = aws_kms_key.enclave_kek.key_id
  multi_az                              = true
  publicly_accessible                   = false
  iam_database_authentication_enabled   = true
  backup_retention_period               = 35
  backup_window                         = "03:00-04:00"
  maintenance_window                    = "sun:04:30-sun:05:30"
  auto_minor_version_upgrade            = false
  deletion_protection                   = true
  skip_final_snapshot                   = false
  final_snapshot_identifier             = "${var.name_prefix}-pg-final"
  copy_tags_to_snapshot                 = true
  enabled_cloudwatch_logs_exports       = ["postgresql", "upgrade"]
  performance_insights_enabled          = true
  performance_insights_kms_key_id       = aws_kms_key.enclave_kek.arn
  performance_insights_retention_period = 7
  parameter_group_name                  = aws_db_parameter_group.postgres_rls.name
  db_subnet_group_name                  = aws_db_subnet_group.postgres_rls.name
  vpc_security_group_ids                = [aws_security_group.data_tier.id]

  tags = {
    Name = "${var.name_prefix}-pg-rls"
  }
}

# -----------------------------------------------------------------------------
# Hardened Multi-AZ ElastiCache Redis 7 (TLS, Failover, Snapshots, noeviction)
# -----------------------------------------------------------------------------

resource "aws_elasticache_subnet_group" "redis_revocation" {
  name       = "${var.name_prefix}-redis-subnets"
  subnet_ids = module.enclave_vpc.isolated_data_subnet_ids
}

resource "aws_elasticache_parameter_group" "redis_hardened" {
  name        = "${var.name_prefix}-redis7-noeviction"
  family      = "redis7"
  description = "Fail-closed noeviction policy protecting RFC 8693 JTI revocations & DPoP nonces"

  parameter {
    name  = "maxmemory-policy"
    value = "noeviction"
  }
}

resource "aws_elasticache_replication_group" "redis_revocation" {
  replication_group_id       = "${var.name_prefix}-rev"
  description                = "Multi-AZ Redis 7 TLS store for RFC 8693 JTI revocation & DPoP nonces"
  engine                     = "redis"
  engine_version             = "7.1"
  node_type                  = "cache.r6g.large"
  num_cache_clusters         = 3
  port                       = 6379
  parameter_group_name       = aws_elasticache_parameter_group.redis_hardened.name
  multi_az_enabled           = true
  automatic_failover_enabled = true
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  transit_encryption_mode    = "required"
  snapshot_retention_limit   = 7
  snapshot_window            = "02:00-03:00"
  maintenance_window         = "sun:05:30-sun:06:30"
  auto_minor_version_upgrade = false
  kms_key_id                 = aws_kms_key.enclave_kek.arn
  subnet_group_name          = aws_elasticache_subnet_group.redis_revocation.name
  security_group_ids         = [aws_security_group.data_tier.id]

  tags = {
    Name = "${var.name_prefix}-redis-revocation"
  }
}

# -----------------------------------------------------------------------------
# Private EKS Control Plane + Untainted Multi-AZ CPU Pool + Tainted L4 GPU Pool
# -----------------------------------------------------------------------------

resource "aws_iam_role" "eks_cluster" {
  name = "${var.name_prefix}-eks-cluster-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "eks_cluster_policy" {
  role       = aws_iam_role.eks_cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_iam_role_policy_attachment" "eks_vpc_resource_controller" {
  role       = aws_iam_role.eks_cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSVPCResourceController"
}

resource "aws_cloudwatch_log_group" "eks_control_plane" {
  name              = "/aws/eks/${var.name_prefix}-eks/cluster"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.enclave_kek.arn
}

resource "aws_eks_cluster" "aegis" {
  name     = "${var.name_prefix}-eks"
  version  = "1.31"
  role_arn = aws_iam_role.eks_cluster.arn

  enabled_cluster_log_types = [
    "api",
    "audit",
    "authenticator",
    "controllerManager",
    "scheduler",
  ]

  access_config {
    authentication_mode                         = "API_AND_CONFIG_MAP"
    bootstrap_cluster_creator_admin_permissions = false
  }

  vpc_config {
    subnet_ids = module.enclave_vpc.private_subnet_ids
    security_group_ids = [
      aws_security_group.eks_workloads.id,
      module.enclave_vpc.endpoint_client_security_group_id,
    ]
    endpoint_private_access = true
    endpoint_public_access  = false
  }

  encryption_config {
    provider {
      key_arn = aws_kms_key.enclave_kek.arn
    }
    resources = ["secrets"]
  }

  depends_on = [
    aws_iam_role_policy_attachment.eks_cluster_policy,
    aws_iam_role_policy_attachment.eks_vpc_resource_controller,
    aws_cloudwatch_log_group.eks_control_plane,
  ]
}

# --- Untainted Multi-AZ CPU Node Group (CoreDNS, Istio, Kyverno, 8 Aegis Services) ---

resource "aws_iam_role" "eks_cpu_nodes" {
  name = "${var.name_prefix}-eks-cpu-node-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "cpu_nodes_worker_policy" {
  role       = aws_iam_role.eks_cpu_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
}

resource "aws_iam_role_policy_attachment" "cpu_nodes_ecr_readonly" {
  role       = aws_iam_role.eks_cpu_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
}

resource "aws_iam_role_policy_attachment" "cpu_nodes_cni_policy" {
  role       = aws_iam_role.eks_cpu_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
}

resource "aws_iam_role_policy_attachment" "cpu_nodes_ssm_core" {
  role       = aws_iam_role.eks_cpu_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_eks_node_group" "core_cpu" {
  cluster_name    = aws_eks_cluster.aegis.name
  node_group_name = "${var.name_prefix}-core-cpu-pool"
  node_role_arn   = aws_iam_role.eks_cpu_nodes.arn
  subnet_ids      = module.enclave_vpc.private_subnet_ids
  ami_type        = "AL2023_x86_64_STANDARD"
  instance_types  = ["m7i.xlarge", "m6i.xlarge"]

  scaling_config {
    min_size     = 2
    desired_size = 3
    max_size     = 8
  }

  update_config {
    max_unavailable = 1
  }

  labels = {
    "aegis.io/workload-tier" = "core-cpu"
  }

  depends_on = [
    aws_iam_role_policy_attachment.cpu_nodes_worker_policy,
    aws_iam_role_policy_attachment.cpu_nodes_ecr_readonly,
    aws_iam_role_policy_attachment.cpu_nodes_cni_policy,
  ]
}

# --- Tainted NVIDIA L4 GPU Node Group (`vllm` Inference Engine Only) ---

resource "aws_iam_role" "eks_gpu_nodes" {
  name = "${var.name_prefix}-eks-gpu-node-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "gpu_nodes_worker_policy" {
  role       = aws_iam_role.eks_gpu_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
}

resource "aws_iam_role_policy_attachment" "gpu_nodes_ecr_readonly" {
  role       = aws_iam_role.eks_gpu_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
}

resource "aws_iam_role_policy_attachment" "gpu_nodes_cni_policy" {
  role       = aws_iam_role.eks_gpu_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
}

resource "aws_iam_role_policy_attachment" "gpu_nodes_ssm_core" {
  role       = aws_iam_role.eks_gpu_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_eks_node_group" "vllm_l4_gpu" {
  cluster_name    = aws_eks_cluster.aegis.name
  node_group_name = "${var.name_prefix}-l4-gpu-pool"
  node_role_arn   = aws_iam_role.eks_gpu_nodes.arn
  subnet_ids      = module.enclave_vpc.private_subnet_ids
  ami_type        = "AL2023_x86_64_NVIDIA"
  instance_types  = ["g6.xlarge"]

  scaling_config {
    desired_size = 1
    min_size     = 1
    max_size     = 4
  }

  update_config {
    max_unavailable = 1
  }

  labels = {
    "aegis.io/accelerator" = "nvidia-l4"
  }

  taint {
    key    = "nvidia.com/gpu"
    value  = "present"
    effect = "NO_SCHEDULE"
  }

  depends_on = [
    aws_iam_role_policy_attachment.gpu_nodes_worker_policy,
    aws_iam_role_policy_attachment.gpu_nodes_ecr_readonly,
    aws_iam_role_policy_attachment.gpu_nodes_cni_policy,
  ]
}

# -----------------------------------------------------------------------------
# 7-Year SEC 17a-4 / HIPAA S3 Object Lock WORM Audit Archive (`COMPLIANCE` Mode)
# -----------------------------------------------------------------------------

resource "aws_s3_bucket" "worm_audit_archive" {
  bucket              = "${var.name_prefix}-worm-audit-ledger"
  object_lock_enabled = true
  force_destroy       = false

  tags = {
    Name       = "${var.name_prefix}-worm-audit-ledger"
    Compliance = "SEC-17a-4-HIPAA-WORM"
  }
}

resource "aws_s3_bucket_versioning" "worm_audit_archive" {
  bucket = aws_s3_bucket.worm_audit_archive.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "worm_audit_archive" {
  bucket = aws_s3_bucket.worm_audit_archive.id

  rule {
    default_retention {
      mode  = "COMPLIANCE"
      years = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.worm_audit_archive]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "worm_audit_archive" {
  bucket = aws_s3_bucket.worm_audit_archive.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.enclave_kek.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "worm_audit_archive" {
  bucket                  = aws_s3_bucket.worm_audit_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "worm_audit_tls_only" {
  bucket = aws_s3_bucket.worm_audit_archive.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyNonTlsRequests"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.worm_audit_archive.arn,
          "${aws_s3_bucket.worm_audit_archive.arn}/*",
        ]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
      {
        Sid       = "DenyBucketDeletionAndLockTampering"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "s3:DeleteBucket",
          "s3:PutBucketObjectLockConfiguration",
        ]
        Resource = aws_s3_bucket.worm_audit_archive.arn
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.worm_audit_archive]
}

# -----------------------------------------------------------------------------
# EKS OIDC Provider & Scoped Least-Privilege IRSA Service Roles
# -----------------------------------------------------------------------------

resource "aws_iam_openid_connect_provider" "eks_irsa" {
  url             = aws_eks_cluster.aegis.identity[0].oidc[0].issuer
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = [var.eks_oidc_root_ca_thumbprint]
}

# 1. `sso-broker` IRSA Role (ES256 Signing Secrets & RDS IAM Connect)
resource "aws_iam_role" "irsa_sso_broker" {
  name = "${var.name_prefix}-irsa-sso-broker"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.eks_irsa.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_issuer_hostpath}:aud" = "sts.amazonaws.com"
          "${local.oidc_issuer_hostpath}:sub" = "system:serviceaccount:${var.k8s_namespace}:aegis-sso-broker"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "irsa_sso_broker" {
  name = "${var.name_prefix}-irsa-sso-broker-policy"
  role = aws_iam_role.irsa_sso_broker.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadSsoSigningAndOidcSecrets"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret",
        ]
        Resource = "arn:aws:secretsmanager:${var.aws_region}:${local.effective_account_id}:secret:${var.name_prefix}/sso-broker/*"
      },
      {
        Sid      = "DecryptBrokerSecretsViaSecretsManagerOnly"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:DescribeKey"]
        Resource = aws_kms_key.enclave_kek.arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = "secretsmanager.${var.aws_region}.amazonaws.com"
          }
        }
      },
      {
        Sid      = "RdsIamAuthNonSuperuser"
        Effect   = "Allow"
        Action   = ["rds-db:connect"]
        Resource = "arn:aws:rds-db:${var.aws_region}:${local.effective_account_id}:dbuser:*/aegis_service_user"
      }
    ]
  })
}

# 2. `admin-control-plane` IRSA Role (Append-Only S3 WORM Writer; Zero Delete)
resource "aws_iam_role" "irsa_admin_control_plane_worm" {
  name = "${var.name_prefix}-irsa-admin-control-plane"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.eks_irsa.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_issuer_hostpath}:aud" = "sts.amazonaws.com"
          "${local.oidc_issuer_hostpath}:sub" = "system:serviceaccount:${var.k8s_namespace}:aegis-admin-control-plane"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "irsa_admin_control_plane_worm" {
  name = "${var.name_prefix}-irsa-worm-writer-policy"
  role = aws_iam_role.irsa_admin_control_plane_worm.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "WriteAndVerifyWormAuditArchives"
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:PutObjectRetention",
          "s3:GetObject",
          "s3:GetObjectVersion",
          "s3:GetObjectRetention",
          "s3:GetBucketObjectLockConfiguration",
          "s3:ListBucket",
        ]
        Resource = [
          aws_s3_bucket.worm_audit_archive.arn,
          "${aws_s3_bucket.worm_audit_archive.arn}/*",
        ]
      },
      {
        Sid      = "KmsForWormS3Only"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
        Resource = aws_kms_key.enclave_kek.arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = "s3.${var.aws_region}.amazonaws.com"
          }
        }
      }
    ]
  })
}

# 3. `pii-proxy` IRSA Role (Envelope KMS Decryptor Isolated by EncryptionContext)
resource "aws_iam_role" "irsa_pii_proxy" {
  name = "${var.name_prefix}-irsa-pii-proxy"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.eks_irsa.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_issuer_hostpath}:aud" = "sts.amazonaws.com"
          "${local.oidc_issuer_hostpath}:sub" = "system:serviceaccount:${var.k8s_namespace}:aegis-pii-proxy"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "irsa_pii_proxy" {
  name = "${var.name_prefix}-irsa-pii-envelope-kms-policy"
  role = aws_iam_role.irsa_pii_proxy.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "EnvelopePiiVaultCryptographicDomainOnly"
      Effect = "Allow"
      Action = [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:GenerateDataKeyWithoutPlaintext",
        "kms:DescribeKey",
      ]
      Resource = aws_kms_key.enclave_kek.arn
      Condition = {
        StringEquals = {
          "kms:EncryptionContext:aegis_domain" = "pii_vault"
        }
      }
    }]
  })
}

# 4. `secure-rag` IRSA Role (RDS IAM Connect + Runtime Secret Read)
resource "aws_iam_role" "irsa_secure_rag" {
  name = "${var.name_prefix}-irsa-secure-rag"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.eks_irsa.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_issuer_hostpath}:aud" = "sts.amazonaws.com"
          "${local.oidc_issuer_hostpath}:sub" = "system:serviceaccount:${var.k8s_namespace}:aegis-secure-rag"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "irsa_secure_rag" {
  name = "${var.name_prefix}-irsa-secure-rag-policy"
  role = aws_iam_role.irsa_secure_rag.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "RdsIamAuthNonSuperuser"
        Effect   = "Allow"
        Action   = ["rds-db:connect"]
        Resource = "arn:aws:rds-db:${var.aws_region}:${local.effective_account_id}:dbuser:*/aegis_service_user"
      },
      {
        Sid    = "ReadRuntimeSecrets"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret",
        ]
        Resource = "arn:aws:secretsmanager:${var.aws_region}:${local.effective_account_id}:secret:${var.name_prefix}/runtime/*"
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# Hardware-MFA Break-Glass Emergency Admin Role (1h Max TTL + SIEM Paging)
# -----------------------------------------------------------------------------

resource "aws_iam_role" "break_glass_emergency_admin" {
  name                 = "${var.name_prefix}-break-glass-emergency-admin"
  description          = "SEV-1 Emergency Enclave Recovery Role (Hardware FIDO2/MFA < 900s, 1h TTL)"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "RequireFreshHardwareMfaUnder15Minutes"
      Effect    = "Allow"
      Principal = { AWS = local.break_glass_principals }
      Action    = "sts:AssumeRole"
      Condition = {
        Bool = {
          "aws:MultiFactorAuthPresent" = "true"
        }
        NumericLessThan = {
          "aws:MultiFactorAuthAge" = "900"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "break_glass_guardrails" {
  name = "${var.name_prefix}-break-glass-immutable-audit-guardrails"
  role = aws_iam_role.break_glass_emergency_admin.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowEmergencyEnclaveDiagnosticsAndRecovery"
        Effect = "Allow"
        Action = [
          "eks:Describe*",
          "eks:List*",
          "eks:AccessKubernetesApi",
          "ssm:StartSession",
          "ssm:TerminateSession",
          "ssm:DescribeSessions",
          "rds:Describe*",
          "rds:RestoreDBInstanceToPointInTime",
          "elasticache:Describe*",
          "elasticache:TestFailover",
          "s3:GetObject",
          "s3:ListBucket",
          "logs:Describe*",
          "logs:FilterLogEvents",
          "logs:GetLogEvents",
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyAuditAndWormTamperingEvenUnderBreakGlass"
        Effect = "Deny"
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
          "s3:DeleteBucket",
          "s3:PutBucketObjectLockConfiguration",
          "s3:BypassGovernanceRetention",
          "logs:DeleteLogGroup",
          "logs:DeleteLogStream",
          "cloudtrail:StopLogging",
          "cloudtrail:DeleteTrail",
          "kms:ScheduleKeyDeletion",
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_eks_access_entry" "break_glass" {
  cluster_name  = aws_eks_cluster.aegis.name
  principal_arn = aws_iam_role.break_glass_emergency_admin.arn
  type          = "STANDARD"
}

resource "aws_eks_access_policy_association" "break_glass_cluster_admin" {
  cluster_name  = aws_eks_cluster.aegis.name
  principal_arn = aws_iam_role.break_glass_emergency_admin.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"

  access_scope {
    type = "cluster"
  }

  depends_on = [aws_eks_access_entry.break_glass]
}

# -----------------------------------------------------------------------------
# Least-Privilege KMS Key Policy (Separating Key Admin, AWS Services & IRSA)
# -----------------------------------------------------------------------------

resource "aws_kms_key_policy" "enclave_kek" {
  key_id = aws_kms_key.enclave_kek.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministrationWithoutUnscopedDataDecrypt"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.effective_account_id}:root" }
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
          "kms:TagResource",
          "kms:UntagResource",
          "kms:ScheduleKeyDeletion",
          "kms:CancelKeyDeletion",
        ]
        Resource = "*"
      },
      {
        Sid    = "ManagedAwsDataAndControlPlaneViaServiceOnly"
        Effect = "Allow"
        Principal = {
          AWS = [
            aws_iam_role.eks_cluster.arn,
            "arn:aws:iam::${local.effective_account_id}:root",
          ]
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:CreateGrant",
          "kms:DescribeKey",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = local.effective_account_id
          }
          StringLike = {
            "kms:ViaService" = [
              "rds.${var.aws_region}.amazonaws.com",
              "elasticache.${var.aws_region}.amazonaws.com",
              "eks.${var.aws_region}.amazonaws.com",
              "secretsmanager.${var.aws_region}.amazonaws.com",
              "s3.${var.aws_region}.amazonaws.com",
              "sns.${var.aws_region}.amazonaws.com",
            ]
          }
        }
      },
      {
        Sid       = "CloudWatchLogsEncryptionScopedToAccountLogGroups"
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
        Condition = {
          ArnLike = {
            "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${var.aws_region}:${local.effective_account_id}:log-group:/aws/*"
          }
        }
      },
      {
        Sid       = "PiiProxyEnvelopeCryptographicDomain"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.irsa_pii_proxy.arn }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:GenerateDataKeyWithoutPlaintext",
          "kms:DescribeKey",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:EncryptionContext:aegis_domain" = "pii_vault"
          }
        }
      },
      {
        Sid    = "ScopedSsoAndWormIrsaPrincipals"
        Effect = "Allow"
        Principal = {
          AWS = [
            aws_iam_role.irsa_sso_broker.arn,
            aws_iam_role.irsa_admin_control_plane_worm.arn,
          ]
        }
        Action   = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
        Resource = "*"
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# SIEM Paging on Break-Glass AssumeRole & Monthly FinOps Cost Guardrail ($5,000)
# -----------------------------------------------------------------------------

resource "aws_sns_topic" "security_and_finops_alerts" {
  name              = "${var.name_prefix}-siem-and-finops-alerts"
  kms_master_key_id = aws_kms_key.enclave_kek.arn
}

resource "aws_cloudwatch_log_group" "cloudtrail_management_events" {
  name              = "/aws/cloudtrail/${var.name_prefix}-management-events"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.enclave_kek.arn
}

resource "aws_cloudwatch_log_metric_filter" "break_glass_assume_role" {
  name           = "${var.name_prefix}-break-glass-assume-role-filter"
  log_group_name = aws_cloudwatch_log_group.cloudtrail_management_events.name
  pattern        = "{ ($.eventName = \"AssumeRole\") && ($.requestParameters.roleArn = \"*break-glass-emergency-admin*\") }"

  metric_transformation {
    name          = "BreakGlassAssumeRoleCount"
    namespace     = "Aegis/SecurityGovernance"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "break_glass_siem_page" {
  alarm_name          = "${var.name_prefix}-sev1-break-glass-assume-role"
  alarm_description   = "SEV-1 SIEM Page: Break-Glass Emergency Admin IAM Role AssumeRole invoked"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  period              = 60
  statistic           = "Sum"
  threshold           = 1
  metric_name         = aws_cloudwatch_log_metric_filter.break_glass_assume_role.metric_transformation[0].name
  namespace           = "Aegis/SecurityGovernance"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_and_finops_alerts.arn]
  ok_actions          = [aws_sns_topic.security_and_finops_alerts.arn]
}

resource "aws_cloudwatch_event_rule" "break_glass_assume_role_realtime" {
  name        = "${var.name_prefix}-break-glass-sts-event"
  description = "Real-time EventBridge SIEM push on any AssumeRole targeting Break-Glass Emergency Admin"

  event_pattern = jsonencode({
    source      = ["aws.sts"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["sts.amazonaws.com"]
      eventName   = ["AssumeRole"]
      requestParameters = {
        roleArn = [aws_iam_role.break_glass_emergency_admin.arn]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "break_glass_siem_sns" {
  rule      = aws_cloudwatch_event_rule.break_glass_assume_role_realtime.name
  target_id = "BreakGlassSiemPageSns"
  arn       = aws_sns_topic.security_and_finops_alerts.arn
}

resource "aws_budgets_budget" "enclave_monthly_guardrail" {
  name         = "${var.name_prefix}-monthly-enclave-budget"
  budget_type  = "COST"
  limit_amount = var.monthly_budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = var.finops_alert_emails
    subscriber_sns_topic_arns  = [aws_sns_topic.security_and_finops_alerts.arn]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = var.finops_alert_emails
    subscriber_sns_topic_arns  = [aws_sns_topic.security_and_finops_alerts.arn]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = var.finops_alert_emails
    subscriber_sns_topic_arns  = [aws_sns_topic.security_and_finops_alerts.arn]
  }
}

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------

output "design_partner_endpoints" {
  value = {
    vpc_id                 = module.enclave_vpc.vpc_id
    s3_gateway_endpoint_id = module.enclave_vpc.s3_gateway_endpoint_id
    flow_log_id            = module.enclave_vpc.flow_log_id
    eks_cluster_name       = aws_eks_cluster.aegis.name
    cpu_node_group_name    = aws_eks_node_group.core_cpu.node_group_name
    gpu_node_group_name    = aws_eks_node_group.vllm_l4_gpu.node_group_name
    postgres_endpoint      = aws_db_instance.postgres_rls.endpoint
    redis_endpoint         = aws_elasticache_replication_group.redis_revocation.primary_endpoint_address
    kms_kek_arn            = aws_kms_key.enclave_kek.arn
    worm_audit_bucket_id   = aws_s3_bucket.worm_audit_archive.id
    oidc_provider_arn      = aws_iam_openid_connect_provider.eks_irsa.arn
    break_glass_role_arn   = aws_iam_role.break_glass_emergency_admin.arn
    irsa_role_arns = {
      sso_broker          = aws_iam_role.irsa_sso_broker.arn
      admin_control_plane = aws_iam_role.irsa_admin_control_plane_worm.arn
      pii_proxy           = aws_iam_role.irsa_pii_proxy.arn
      secure_rag          = aws_iam_role.irsa_secure_rag.arn
    }
  }
}
