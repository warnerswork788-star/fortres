package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type fortressProvider struct{}

// New is the provider factory passed to providerserver.Serve.
func New() provider.Provider { return &fortressProvider{} }

func (p *fortressProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "fortress"
}

type providerModel struct {
	Endpoint   types.String `tfsdk:"endpoint"`
	AdminToken types.String `tfsdk:"admin_token"`
}

func (p *fortressProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			"endpoint":    schema.StringAttribute{Required: true, Description: "Fortress base URL, e.g. https://gateway.example.com"},
			"admin_token": schema.StringAttribute{Required: true, Sensitive: true, Description: "ADMIN_TOKEN for the control-plane admin API."},
		},
	}
}

func (p *fortressProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.ResourceData = NewClient(m.Endpoint.ValueString(), m.AdminToken.ValueString())
}

func (p *fortressProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewTenantResource}
}

func (p *fortressProvider) DataSources(_ context.Context) []func() datasource.DataSource { return nil }
