package provider

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type roleFixture struct {
	accessControl
	role     cql.Role
	exists   bool
	failRead bool
}

func (f *roleFixture) GetRole(_ context.Context, name string) (cql.Role, bool, error) {
	if f.failRead {
		return cql.Role{}, false, errors.New("unavailable")
	}
	return f.role, f.exists && name == f.role.Name, nil
}
func (f *roleFixture) CreateRole(_ context.Context, role cql.Role) error {
	f.exists = true
	f.role = role
	return nil
}
func (f *roleFixture) UpdateRole(_ context.Context, role cql.Role) error {
	if role.MemberOf != nil {
		return errors.New("member_of is observation only")
	}
	f.role.Login, f.role.Superuser = role.Login, role.Superuser
	return nil
}
func (f *roleFixture) DeleteRole(_ context.Context, _ string) error { f.exists = false; return nil }

func TestRoleCreateSeededReadUpdateAndDelete(t *testing.T) {
	ctx := t.Context()
	r := NewRoleResource().(*roleResource)
	f := &roleFixture{}
	r.client = f
	seed := emptyResourceState(t, r)
	plan := tfsdk.Plan{Schema: seed.Schema}
	requireDiags(t, plan.Set(ctx, roleState{Role: types.StringValue("reports"), CanLogin: types.BoolValue(false), IsSuperuser: types.BoolValue(false), MemberOf: types.ListUnknown(types.StringType)}))
	create := resource.CreateResponse{State: seed}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &create)
	requireDiags(t, create.Diagnostics)
	var value roleState
	requireDiags(t, create.State.Get(ctx, &value))
	if value.ID.ValueString() != "reports" || value.MemberOf.IsNull() {
		t.Fatalf("unexpected initial state: %+v", value)
	}
	f.failRead = true
	partial := resource.CreateResponse{State: seed}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &partial)
	var retained roleState
	requireDiags(t, partial.State.Get(ctx, &retained))
	if !partial.Diagnostics.HasError() || retained.ID.ValueString() != "reports" {
		t.Fatal("successful write lost its role identity after a read failure")
	}
	f.failRead = false
	f.role.MemberOf = []string{"reader", "analyst"}
	f.role.Login = true
	requireDiags(t, seed.SetAttribute(ctx, path.Root("id"), "reports"))
	read := resource.ReadResponse{State: seed}
	r.Read(ctx, resource.ReadRequest{State: seed}, &read)
	requireDiags(t, read.Diagnostics)
	requireDiags(t, read.State.Get(ctx, &value))
	var members []string
	requireDiags(t, value.MemberOf.ElementsAs(ctx, &members, false))
	if !value.CanLogin.ValueBool() || !slices.Equal(members, []string{"analyst", "reader"}) {
		t.Fatalf("role drift and direct memberships: %+v", value)
	}
	update := resource.UpdateResponse{State: read.State}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: read.State}, &update)
	requireDiags(t, update.Diagnostics)
	if f.role.Login || len(f.role.MemberOf) != 2 {
		t.Fatal("update must change login and preserve direct memberships")
	}
	del := resource.DeleteResponse{State: update.State}
	r.Delete(ctx, resource.DeleteRequest{State: update.State}, &del)
	requireDiags(t, del.Diagnostics)
	r.Read(ctx, resource.ReadRequest{State: update.State}, &read)
	requireDiags(t, read.Diagnostics)
	if !read.State.Raw.IsNull() {
		t.Fatal("dropped role remains in state")
	}
}
