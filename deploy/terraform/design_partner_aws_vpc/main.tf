# =============================================================================
# Design-Partner Single-Tenant AWS Enclave (Real `hashicorp/aws` Resources)
# Wires Zero-Egress PrivateLink VPC + KMS + Multi-AZ RDS Postgres 17 (FORCE RLS)
# + ElastiCache Redis 7 (TLS) + Private EKS + NVIDIA L4 (`g6.xlarge`) GPU Pool.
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
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "partner_slug" {
  type    = string
  default = "partner-alpha"
}

variable "vpc_cidr" {
  type    = string
  default = "10.240.0.0/16"
}

module "enclave_vpc" {
  source     = "../aws_airgap_vpc/modules/aws_enclave"
  aws_region = var.aws_region
  vpc_cidr   = var.vpc_cidr
  private_subnets = {
    "${var.aws_region}a" = cidrsubnet(var.vpc_cidr, 4, 0)
    "${var.aws_region}b" = cidrsubnet(var.vpc_cidr, 4, 1)
    "${var.aws_region}c" = cidrsubnet(var.vpc_cidr, 4, 2)
  }
}

resource "aws_kms_key" "enclave_kek" {
  description             = "Aegis Design-Partner Envelope KEK (RDS, Redis, EKS Secrets & PII Vault)"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_security_group" "data_tier" {
  name        = "aegis-${var.partner_slug}-data-tier"
  description = "Least-privilege PostgreSQL 5432 and Redis 6379 strictly inside enclave CIDR"
  vpc_id      = module.enclave_vpc.vpc_id

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  ingress {
    from_port   = 6379
    to_port     = 6379
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_db_subnet_group" "postgres_rls" {
  name       = "aegis-${var.partner_slug}-pg-subnets"
  subnet_ids = module.enclave_vpc.private_subnet_ids
}

resource "aws_db_instance" "postgres_rls" {
  identifier                          = "aegis-${var.partner_slug}-pg-rls"
  engine                              = "postgres"
  engine_version                      = "17.2"
  instance_class                      = "db.r6g.large"
  allocated_storage                   = 100
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.enclave_kek.arn
  db_name                             = "aegis"
  username                            = "aegis_migrator"
  manage_master_user_password         = true
  multi_az                            = true
  publicly_accessible                 = false
  iam_database_authentication_enabled = true
  deletion_protection                 = true
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "aegis-${var.partner_slug}-pg-final"
  db_subnet_group_name                = aws_db_subnet_group.postgres_rls.name
  vpc_security_group_ids              = [aws_security_group.data_tier.id]
}

resource "aws_elasticache_subnet_group" "redis_revocation" {
  name       = "aegis-${var.partner_slug}-redis-subnets"
  subnet_ids = module.enclave_vpc.private_subnet_ids
}

resource "aws_elasticache_replication_group" "redis_revocation" {
  replication_group_id       = "aegis-${var.partner_slug}-rev"
  description                = "Multi-AZ Redis 7 TLS store for RFC 8693 JTI revocation & DPoP nonces"
  engine                     = "redis"
  engine_version             = "7.1"
  node_type                  = "cache.t4g.medium"
  num_cache_clusters         = 2
  port                       = 6379
  automatic_failover_enabled = true
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  kms_key_id                 = aws_kms_key.enclave_kek.arn
  subnet_group_name          = aws_elasticache_subnet_group.redis_revocation.name
  security_group_ids         = [aws_security_group.data_tier.id]
}

resource "aws_iam_role" "eks_cluster" {
  name = "aegis-${var.partner_slug}-eks-cluster-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_eks_cluster" "aegis" {
  name     = "aegis-${var.partner_slug}-eks"
  version  = "1.31"
  role_arn = aws_iam_role.eks_cluster.arn

  vpc_config {
    subnet_ids              = module.enclave_vpc.private_subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = false
  }

  encryption_config {
    provider {
      key_arn = aws_kms_key.enclave_kek.arn
    }
    resources = ["secrets"]
  }
}

resource "aws_iam_role" "eks_gpu_nodes" {
  name = "aegis-${var.partner_slug}-eks-gpu-node-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_eks_node_group" "vllm_l4_gpu" {
  cluster_name    = aws_eks_cluster.aegis.name
  node_group_name = "aegis-${var.partner_slug}-l4-gpu-pool"
  node_role_arn   = aws_iam_role.eks_gpu_nodes.arn
  subnet_ids      = module.enclave_vpc.private_subnet_ids
  ami_type        = "AL2023_x86_64_NVIDIA"
  instance_types  = ["g6.xlarge"]

  scaling_config {
    desired_size = 1
    min_size     = 1
    max_size     = 4
  }

  labels = {
    "aegis.io/accelerator" = "nvidia-l4"
  }

  taint {
    key    = "nvidia.com/gpu"
    value  = "present"
    effect = "NO_SCHEDULE"
  }
}

output "design_partner_endpoints" {
  value = {
    vpc_id            = module.enclave_vpc.vpc_id
    eks_cluster_name  = aws_eks_cluster.aegis.name
    postgres_endpoint = aws_db_instance.postgres_rls.endpoint
    redis_endpoint    = aws_elasticache_replication_group.redis_revocation.primary_endpoint_address
    kms_kek_arn       = aws_kms_key.enclave_kek.arn
  }
}
