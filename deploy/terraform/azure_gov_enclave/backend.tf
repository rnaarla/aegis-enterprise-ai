# =============================================================================
# Sovereign Azure Government Remote State Backend (Blob Lease State Locking)
# - Offline CI/air-gap validation runs `terraform init -backend=false` cleanly.
# - Production applies run `terraform init -backend-config=backend.hcl` in
#   Azure US Government (`environment = "usgovernment"`).
# =============================================================================

terraform {
  backend "azurerm" {
    environment      = "usgovernment"
    use_azuread_auth = true
  }
}
