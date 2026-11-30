# =============================================================================
# Remote State Backend (KMS-Encrypted S3 + Native Terraform `.tflock` Locking)
# - Offline CI/air-gap validation runs `terraform init -backend=false` cleanly.
# - Production applies run `terraform init -backend-config=backend.hcl` (see
#   `backend.tf.example`) to enforce KMS encryption and S3 native lockfiles.
# =============================================================================

terraform {
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}
