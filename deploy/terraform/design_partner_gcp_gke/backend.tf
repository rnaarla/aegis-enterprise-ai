# =============================================================================
# Google Cloud Storage Remote State Backend (Native GCS Object Generation Lock)
# - Offline CI/air-gap validation runs `terraform init -backend=false` cleanly.
# - Production applies run `terraform init -backend-config=backend.hcl` (see
#   `backend.tf.example`) with CMEK encryption and Workload Identity Federation.
# =============================================================================

terraform {
  backend "gcs" {}
}
