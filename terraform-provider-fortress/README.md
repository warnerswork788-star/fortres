# terraform-provider-fortress

Manage [Fortress](https://github.com/warnerswork788-star/fortres) as Terraform resources. Today it manages
multi-tenant **tenants** through the control-plane admin API; more resources (policies, agent passports) are
natural follow-ons.

```hcl
provider "fortress" {
  endpoint    = "https://gateway.example.com"
  admin_token = var.fortress_admin_token   # ADMIN_TOKEN; keep it in a secret, not in VCS
}

resource "fortress_tenant" "acme" {
  id        = "acme"
  hostnames = ["acme.example.com"]
  secret    = var.acme_tenant_secret       # 32+ random chars
}
```

## Build & test

```bash
go build ./...      # compiles the provider
go test ./...       # unit tests the admin-API client against an httptest mock
```

Acceptance tests (`TF_ACC=1 go test`) drive a real `terraform` against a live gateway and are **not** run here
(the `terraform` binary isn't present in the build sandbox); the client logic is covered by the unit tests and the
provider is verified to build and `go vet` clean. Pin of `terraform-plugin-framework` is `v1.13.0` (Go 1.24
compatible).

## Scope

Resource `fortress_tenant` → Create/Update upsert via `POST /.fortress/admin/tenant`, Read via
`GET /.fortress/admin/tenants`, Delete via `POST /.fortress/admin/tenant-remove`. Secrets are marked sensitive.
