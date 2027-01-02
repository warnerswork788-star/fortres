terraform {
  required_providers {
    fortress = {
      source = "warnerswork788-star/fortress"
    }
  }
}

provider "fortress" {
  endpoint    = "https://gateway.example.com"
  admin_token = var.fortress_admin_token # keep in a TF_VAR_/secret, never in VCS
}

resource "fortress_tenant" "acme" {
  id        = "acme"
  hostnames = ["acme.example.com", "www.acme.example.com"]
  secret    = var.acme_tenant_secret
}
