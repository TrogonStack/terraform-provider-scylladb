package provider

import (
	"context"
	"slices"
	"testing"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type grantFixture struct {
	accessControl
	privileges []string
}

func (f *grantFixture) ListGrants(context.Context, string, cql.Target) ([]string, error) {
	return slices.Clone(f.privileges), nil
}
func (f *grantFixture) ExpandPrivileges(_ context.Context, _ cql.Target, p []string) ([]string, error) {
	if slices.Contains(p, "ALL PERMISSIONS") {
		return []string{"MODIFY", "SELECT"}, nil
	}
	return p, nil
}
func (f *grantFixture) Grant(_ context.Context, g cql.Grant) error {
	f.privileges = append(f.privileges, g.Privilege)
	return nil
}
func (f *grantFixture) Revoke(_ context.Context, g cql.Grant) error {
	f.privileges = slices.DeleteFunc(f.privileges, func(p string) bool { return p == g.Privilege })
	return nil
}

func TestGrantIdentityAndSeededLifecycle(t *testing.T) {
	ctx := t.Context()
	r := NewGrantResource().(*grantResource)
	f := &grantFixture{privileges: []string{"MODIFY"}}
	r.client = f
	for _, id := range []string{"reports|SELECT|ALL KEYSPACES||", "reports|SELECT|KEYSPACE|stats|", "reports|SELECT|TABLE|stats|daily"} {
		s, err := parseGrantID(id)
		if err != nil {
			t.Fatal(err)
		}
		g, err := s.grant()
		if err != nil || grantID(g) != id {
			t.Fatalf("invalid round trip for %q: %v", id, err)
		}
	}
	for _, id := range []string{"reports|SELECT|KEYSPACE|stats", "reports|SELECT|KEYSPACE||", "|SELECT|TABLE|stats|daily", "reports|SELECT|TABLE|stats|daily|x"} {
		if _, err := parseGrantID(id); err == nil {
			t.Fatalf("accepted invalid identity %q", id)
		}
	}
	id := "reports|SELECT|TABLE|stats|daily"
	s, err := parseGrantID(id)
	if err != nil {
		t.Fatal(err)
	}
	state := emptyResourceState(t, r)
	plan := tfsdk.Plan{Schema: state.Schema}
	requireDiags(t, plan.Set(ctx, s))
	create := resource.CreateResponse{State: state}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &create)
	requireDiags(t, create.Diagnostics)
	requireDiags(t, state.SetAttribute(ctx, path.Root("id"), id))
	imported := resource.ImportStateResponse{State: emptyResourceState(t, r)}
	r.ImportState(ctx, resource.ImportStateRequest{ID: id}, &imported)
	requireDiags(t, imported.Diagnostics)
	var importedData grantState
	requireDiags(t, imported.State.Get(ctx, &importedData))
	if importedData.RoleName.ValueString() != "reports" {
		t.Fatal("import did not decode the role")
	}
	s.RoleName = types.StringValue("other")
	s.ID = types.StringValue(id)
	_, existing, err := s.identity()
	if err != nil || existing.Role != "reports" {
		t.Fatalf("seeded configuration overrode external identity: %+v, %v", existing, err)
	}
	read := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &read)
	requireDiags(t, read.Diagnostics)
	var observed grantState
	requireDiags(t, read.State.Get(ctx, &observed))
	var permissions []string
	requireDiags(t, observed.Permissions.ElementsAs(ctx, &permissions, false))
	if !slices.Equal(permissions, []string{"MODIFY", "SELECT"}) {
		t.Fatalf("observed %v", permissions)
	}
	del := resource.DeleteResponse{State: read.State}
	r.Delete(ctx, resource.DeleteRequest{State: read.State}, &del)
	requireDiags(t, del.Diagnostics)
	if !slices.Equal(f.privileges, []string{"MODIFY"}) {
		t.Fatalf("revoke touched a different grant: %v", f.privileges)
	}
	r.Read(ctx, resource.ReadRequest{State: state}, &read)
	requireDiags(t, read.Diagnostics)
	if !read.State.Raw.IsNull() {
		t.Fatal("removed direct privilege is present in state")
	}
}
