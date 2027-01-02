// terraform-provider-fortress: manage Fortress (tenants, via the control-plane admin API) as Terraform resources.
package main

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/warnerswork788-star/terraform-provider-fortress/internal/provider"
)

func main() {
	_ = providerserver.Serve(context.Background(), provider.New, providerserver.ServeOpts{
		Address: "registry.terraform.io/warnerswork788-star/fortress",
	})
}
