package provider

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

type bindingsFixture struct {
	accessControl
	target   cql.Target
	bindings map[string][]string
	exists   bool
	readErr  error
	writes   int
}

func (f *bindingsFixture) TargetExists(_ context.Context, t cql.Target) (bool, error) {
	return f.exists && t == f.target, nil
}
func (f *bindingsFixture) GetBindings(_ context.Context, _ cql.Target) (map[string][]string, error) {
	return f.bindings, f.readErr
}
func (f *bindingsFixture) ReconcileBindings(_ context.Context, _ cql.Target, v map[string][]string) error {
	f.writes++
	f.bindings = v
	return nil
}
func (f *bindingsFixture) ExpandPrivileges(_ context.Context, _ cql.Target, _ []string) ([]string, error) {
	return []string{"MODIFY", "SELECT"}, nil
}

func emptyResourceState(t *testing.T, r resource.Resource) tfsdk.State {
	t.Helper()
	var resp resource.SchemaResponse
	r.Schema(t.Context(), resource.SchemaRequest{}, &resp)
	requireDiags(t, resp.Diagnostics)
	state := tfsdk.State{Schema: resp.Schema, Raw: tftypes.NewValue(resp.Schema.Type().TerraformType(t.Context()), nil)}
	return state
}

func requireDiags(t *testing.T, d diag.Diagnostics) {
	t.Helper()
	if d.HasError() {
		t.Fatalf("unexpected diagnostics: %v", d)
	}
}

func TestBindingResourceAuthoritativeLifecycle(t *testing.T) {
	for _, tc := range []struct {
		resource *bindingsResource
		target   cql.Target
		id       string
	}{
		{NewKeyspaceGrantsResource().(*bindingsResource), cql.Target{Kind: cql.Keyspace, Keyspace: "warehouse"}, "warehouse"},
		{NewTableGrantsResource().(*bindingsResource), cql.Target{Kind: cql.Table, Keyspace: "warehouse", Table: "stock"}, "warehouse.stock"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			ctx := t.Context()
			r := tc.resource
			f := &bindingsFixture{target: tc.target, exists: true, bindings: map[string][]string{"reader": {"SELECT"}}}
			r.client = f
			seed := emptyResourceState(t, r)
			requireDiags(t, seed.SetAttribute(ctx, path.Root("id"), tc.id))
			req := resource.ReadRequest{State: seed}
			read := resource.ReadResponse{State: seed}
			r.Read(ctx, req, &read)
			requireDiags(t, read.Diagnostics)
			var entries types.Set
			requireDiags(t, read.State.GetAttribute(ctx, path.Root("grant"), &entries))
			var d diag.Diagnostics
			got, known := decodeBindings(ctx, entries, tc.target, &d)
			requireDiags(t, d)
			if !known || !reflect.DeepEqual(got, f.bindings) {
				t.Fatalf("read direct grants: %v", got)
			}
			plan := tfsdk.Plan{Schema: seed.Schema, Raw: read.State.Raw}
			requireDiags(t, plan.SetAttribute(ctx, path.Root("grant"), encodeBindings(ctx, nil, &d)))
			update := resource.UpdateResponse{State: read.State}
			r.Update(ctx, resource.UpdateRequest{Plan: plan, State: read.State}, &update)
			requireDiags(t, update.Diagnostics)
			if len(f.bindings) != 0 || f.writes != 1 {
				t.Fatalf("empty desired set: reads=%v writes=%d", f.bindings, f.writes)
			}
			f.bindings = map[string][]string{"writer": {"MODIFY"}}
			del := resource.DeleteResponse{State: update.State}
			r.Delete(ctx, resource.DeleteRequest{State: update.State}, &del)
			requireDiags(t, del.Diagnostics)
			if len(f.bindings) != 0 || f.writes != 2 {
				t.Fatal("delete left direct grants")
			}
			f.readErr = errors.New("read unavailable")
			failure := resource.ReadResponse{State: update.State}
			r.Read(ctx, resource.ReadRequest{State: update.State}, &failure)
			if !failure.Diagnostics.HasError() || failure.State.Raw.IsNull() {
				t.Fatal("read error must retain state")
			}
			f.exists = false
			missing := resource.ReadResponse{State: update.State}
			r.Read(ctx, resource.ReadRequest{State: update.State}, &missing)
			requireDiags(t, missing.Diagnostics)
			if !missing.State.Raw.IsNull() {
				t.Fatal("missing table/keyspace must disappear from state")
			}
		})
	}
}

func TestBindingResourcePreservesPermissionGroupUntilDrift(t *testing.T) {
	r := NewTableGrantsResource().(*bindingsResource)
	target := cql.Target{Kind: cql.Table, Keyspace: "demo", Table: "logs"}
	f := &bindingsFixture{target: target, exists: true}
	r.client = f
	var d diag.Diagnostics
	prior := encodeBindings(t.Context(), map[string][]string{"viewer": {"ALL PERMISSIONS"}}, &d)
	for _, tc := range []struct{ actual, want []string }{
		{[]string{"SELECT", "MODIFY"}, []string{"ALL PERMISSIONS"}},
		{[]string{"SELECT"}, []string{"SELECT"}},
	} {
		observed := map[string][]string{"viewer": tc.actual}
		r.preservePermissionGroups(t.Context(), target, prior, observed, &d)
		requireDiags(t, d)
		if !reflect.DeepEqual(observed["viewer"], tc.want) {
			t.Errorf("got %v want %v", observed, tc.want)
		}
	}
}

func TestBindingDuplicateRole(t *testing.T) {
	ctx := t.Context()
	makeSet := func(p string) types.Set {
		v, d := types.SetValueFrom(ctx, types.StringType, []string{p})
		requireDiags(t, d)
		return v
	}
	set, d := types.SetValueFrom(ctx, bindingType, []bindingEntry{
		{Role: types.StringValue("worker"), Privileges: makeSet("MODIFY")},
		{Role: types.StringValue("worker"), Privileges: makeSet("SELECT")},
	})
	requireDiags(t, d)
	var diagnostics diag.Diagnostics
	_, known := decodeBindings(ctx, set, cql.Target{Kind: cql.Table, Keyspace: "demo", Table: "logs"}, &diagnostics)
	if known || !diagnostics.HasError() {
		t.Fatal("duplicate role blocks must fail before writing")
	}
}
