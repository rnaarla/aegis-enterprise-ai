# =============================================================================
# Commercial Azure Remote State Backend (Entra ID OIDC + Native Blob Lease Lock)
# - Offline CI/air-gap validation runs `terraform init -backend=false` cleanly.
# - Production applies run `terraform init -backend-config=backend.hcl` (see
#   `backend.tf.example`) to enforce Entra ID RBAC auth and Azure Blob leases.
# =============================================================================

terraform {
  backend "azurerm" {
    use_azuread_auth = true
  }
}
