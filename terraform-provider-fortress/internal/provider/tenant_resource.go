package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type tenantResource struct{ client *Client }

func NewTenantResource() resource.Resource { return &tenantResource{} }

type tenantModel struct {
	ID        types.String `tfsdk:"id"`
	Hostnames types.List   `tfsdk:"hostnames"`
	Secret    types.String `tfsdk:"secret"`
}

func (r *tenantResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_tenant"
}

func (r *tenantResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			"id":        schema.StringAttribute{Required: true, Description: "Tenant id (stable key)."},
			"hostnames": schema.ListAttribute{Required: true, ElementType: types.StringType},
			"secret":    schema.StringAttribute{Required: true, Sensitive: true, Description: "Tenant signing secret (32+ chars)."},
		},
	}
}

func (r *tenantResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	r.client, _ = req.ProviderData.(*Client)
}

func (r *tenantResource) tenantFromModel(ctx context.Context, m tenantModel) (Tenant, bool) {
	var hosts []string
	_ = m.Hostnames.ElementsAs(ctx, &hosts, false)
	return Tenant{ID: m.ID.ValueString(), Hostnames: hosts, Secret: m.Secret.ValueString()}, true
}

func (r *tenantResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m tenantModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, _ := r.tenantFromModel(ctx, m)
	if err := r.client.UpsertTenant(t); err != nil {
		resp.Diagnostics.AddError("create tenant failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *tenantResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m tenantModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := r.client.GetTenant(m.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("read tenant failed", err.Error())
		return
	}
	if got == nil {
		resp.State.RemoveResource(ctx) // drifted/deleted out of band
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *tenantResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m tenantModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, _ := r.tenantFromModel(ctx, m)
	if err := r.client.UpsertTenant(t); err != nil {
		resp.Diagnostics.AddError("update tenant failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *tenantResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m tenantModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.RemoveTenant(m.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("delete tenant failed", err.Error())
	}
}
