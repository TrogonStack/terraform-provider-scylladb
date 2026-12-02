package provider

import (
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type keyspaceFixture struct {
	definition cql.KeyspaceDefinition
	exists     bool
	readError  error
	writes     int
	deletes    int
}

func (f *keyspaceFixture) GetKeyspace(_ context.Context, name string) (cql.KeyspaceDefinition, bool, error) {
	return f.definition, f.exists && name == f.definition.Name, f.readError
}

func (f *keyspaceFixture) CreateKeyspace(_ context.Context, definition cql.KeyspaceDefinition) error {
	f.writes++
	f.definition, f.exists = definition, true
	return nil
}

func (f *keyspaceFixture) UpdateKeyspace(_ context.Context, definition cql.KeyspaceDefinition) error {
	if err := definition.ValidateUpdate(f.definition); err != nil {
		return err
	}
	f.writes++
	if definition.Tablets == nil {
		definition.Tablets = f.definition.Tablets
	}
	f.definition = definition
	return nil
}

func (f *keyspaceFixture) DeleteKeyspace(_ context.Context, _ string) error {
	f.deletes++
	f.exists = false
	return nil
}

func keyspaceTestState(t *testing.T) keyspaceState {
	t.Helper()
	data := keyspaceState{DeletionProtection: types.BoolValue(true)}
	var diagnostics diag.Diagnostics
	encodeKeyspace(t.Context(), cql.KeyspaceDefinition{Name: "warehouse", DurableWrites: true, Replication: cql.Replication{Class: cql.NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 1}}}, &data, &diagnostics)
	requireDiags(t, diagnostics)
	return data
}

func TestKeyspaceLifecycleImportDriftAndDeletionProtection(t *testing.T) {
	ctx := t.Context()
	r := NewKeyspaceResource().(*keyspaceResource)
	f := &keyspaceFixture{}
	r.client = f
	seed := emptyResourceState(t, r)
	plan := tfsdk.Plan{Schema: seed.Schema}
	data := keyspaceTestState(t)
	data.ID = types.StringUnknown()
	data.Tablets = types.ObjectUnknown(tabletsAttributeTypes)
	requireDiags(t, plan.Set(ctx, data))
	create := resource.CreateResponse{State: seed}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &create)
	requireDiags(t, create.Diagnostics)
	if !f.exists || f.writes != 1 {
		t.Fatal("keyspace creation did not reach the client")
	}
	var observed keyspaceState
	requireDiags(t, create.State.Get(ctx, &observed))
	if observed.ID.ValueString() != "warehouse" || !observed.DeletionProtection.ValueBool() {
		t.Fatal("created keyspace lost identity or safe deletion default")
	}
	blocked := resource.DeleteResponse{State: create.State}
	r.Delete(ctx, resource.DeleteRequest{State: create.State}, &blocked)
	if !blocked.Diagnostics.HasError() || f.deletes != 0 || !f.exists {
		t.Fatal("default deletion protection allowed a database mutation")
	}
	for _, protection := range []types.Bool{types.BoolNull(), types.BoolUnknown()} {
		state := create.State
		requireDiags(t, state.SetAttribute(ctx, path.Root("deletion_protection"), protection))
		blocked = resource.DeleteResponse{State: state}
		r.Delete(ctx, resource.DeleteRequest{State: state}, &blocked)
		if !blocked.Diagnostics.HasError() || f.deletes != 0 {
			t.Fatal("unknown or missing deletion protection did not fail closed")
		}
	}
	f.definition.DurableWrites = false
	f.definition.Replication.Datacenters = maps.Clone(f.definition.Replication.Datacenters)
	f.definition.Replication.Datacenters["region-a"] = 2
	read := resource.ReadResponse{State: create.State}
	r.Read(ctx, resource.ReadRequest{State: create.State}, &read)
	requireDiags(t, read.Diagnostics)
	requireDiags(t, read.State.Get(ctx, &observed))
	if observed.DurableWrites.ValueBool() {
		t.Fatal("read did not observe database drift")
	}
	update := resource.UpdateResponse{State: read.State}
	r.Update(ctx, resource.UpdateRequest{State: read.State, Plan: plan}, &update)
	requireDiags(t, update.Diagnostics)
	if !f.definition.DurableWrites || f.definition.Replication.Datacenters["region-a"] != 1 || f.writes != 2 {
		t.Fatal("keyspace drift was not reconciled")
	}
	imported := resource.ImportStateResponse{State: seed}
	r.ImportState(ctx, resource.ImportStateRequest{ID: "warehouse"}, &imported)
	requireDiags(t, imported.Diagnostics)
	adopted := resource.ReadResponse{State: imported.State}
	r.Read(ctx, resource.ReadRequest{State: imported.State}, &adopted)
	requireDiags(t, adopted.Diagnostics)
	requireDiags(t, adopted.State.Get(ctx, &observed))
	if observed.Name.ValueString() != "warehouse" || !observed.DeletionProtection.ValueBool() || f.writes != 2 {
		t.Fatal("import mutated the database or did not restore deletion protection")
	}
	plan.Raw = update.State.Raw
	requireDiags(t, plan.SetAttribute(ctx, path.Root("deletion_protection"), false))
	unprotect := resource.UpdateResponse{State: update.State}
	r.Update(ctx, resource.UpdateRequest{State: update.State, Plan: plan}, &unprotect)
	requireDiags(t, unprotect.Diagnostics)
	del := resource.DeleteResponse{State: unprotect.State}
	r.Delete(ctx, resource.DeleteRequest{State: unprotect.State}, &del)
	requireDiags(t, del.Diagnostics)
	if f.deletes != 1 || f.exists {
		t.Fatal("explicitly unprotected keyspace was not deleted")
	}
	read = resource.ReadResponse{State: unprotect.State}
	r.Read(ctx, resource.ReadRequest{State: unprotect.State}, &read)
	requireDiags(t, read.Diagnostics)
	if !read.State.Raw.IsNull() {
		t.Fatal("missing keyspace remained in state")
	}
}

func TestKeyspaceReadFailureRetainsIdentityAfterCreate(t *testing.T) {
	ctx := t.Context()
	r := NewKeyspaceResource().(*keyspaceResource)
	f := &keyspaceFixture{readError: errors.New("unavailable")}
	r.client = f
	seed := emptyResourceState(t, r)
	plan := tfsdk.Plan{Schema: seed.Schema}
	requireDiags(t, plan.Set(ctx, keyspaceTestState(t)))
	created := resource.CreateResponse{State: seed}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
	var data keyspaceState
	requireDiags(t, created.State.Get(ctx, &data))
	if !created.Diagnostics.HasError() || data.ID.ValueString() != "warehouse" || !f.exists {
		t.Fatal("post-create read failure lost the database identity")
	}
	read := resource.ReadResponse{State: created.State}
	r.Read(ctx, resource.ReadRequest{State: created.State}, &read)
	if !read.Diagnostics.HasError() || read.State.Raw.IsNull() {
		t.Fatal("read failure removed the resource")
	}
}

func TestKeyspaceRejectsInvalidPlansBeforeMutation(t *testing.T) {
	ctx := t.Context()
	r := NewKeyspaceResource().(*keyspaceResource)
	f := &keyspaceFixture{}
	r.client = f
	seed := emptyResourceState(t, r)
	for _, mutate := range []func(*keyspaceState){
		func(data *keyspaceState) { data.Name = types.StringValue("warehouse;DROP ROLE") },
		func(data *keyspaceState) { data.Name = types.StringValue("system_auth") },
		func(data *keyspaceState) { data.Name = types.StringUnknown() },
		func(data *keyspaceState) { data.Replication = types.ObjectUnknown(replicationAttributeTypes) },
		func(data *keyspaceState) { data.DurableWrites = types.BoolUnknown() },
	} {
		data := keyspaceTestState(t)
		mutate(&data)
		plan := tfsdk.Plan{Schema: seed.Schema}
		requireDiags(t, plan.Set(ctx, data))
		created := resource.CreateResponse{State: seed}
		r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
		if !created.Diagnostics.HasError() || f.writes != 0 {
			t.Fatal("invalid keyspace plan reached a database write")
		}
	}
	for _, name := range []string{"", "system", "x.y"} {
		imported := resource.ImportStateResponse{State: seed}
		r.ImportState(ctx, resource.ImportStateRequest{ID: name}, &imported)
		if !imported.Diagnostics.HasError() {
			t.Fatal("invalid keyspace import accepted")
		}
	}
}

func TestKeyspaceRejectsTabletTransitionDuringPlanning(t *testing.T) {
	ctx := t.Context()
	r := NewKeyspaceResource().(*keyspaceResource)
	seed := emptyResourceState(t, r)
	current := keyspaceTestState(t)
	var d diag.Diagnostics
	current.Tablets, d = types.ObjectValueFrom(ctx, tabletsAttributeTypes, tabletsState{Enabled: types.BoolValue(false)})
	requireDiags(t, d)
	requireDiags(t, seed.Set(ctx, current))
	plan := tfsdk.Plan(seed)
	requireDiags(t, plan.SetAttribute(ctx, path.Root("tablets").AtName("enabled"), true))
	response := resource.ModifyPlanResponse{Plan: plan}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: seed, Plan: plan}, &response)
	if !response.Diagnostics.HasError() {
		t.Fatal("tablet transition reached apply instead of failing the plan")
	}
}

func TestKeyspaceReplicationConfigurationKeepsAbsentOptionsAbsent(t *testing.T) {
	ctx := t.Context()
	for _, replication := range []replicationState{
		{Class: types.StringValue(cql.NetworkTopologyStrategy), Datacenters: types.MapValueMust(types.Int64Type, map[string]attr.Value{"region-a": types.Int64Value(1)}), ReplicationFactor: types.Int64Value(0)},
		{Class: types.StringValue(cql.SimpleStrategy), Datacenters: types.MapValueMust(types.Int64Type, map[string]attr.Value{}), ReplicationFactor: types.Int64Value(1)},
	} {
		data := keyspaceTestState(t)
		var d diag.Diagnostics
		data.Replication, d = types.ObjectValueFrom(ctx, replicationAttributeTypes, replication)
		requireDiags(t, d)
		if _, known := decodeKeyspace(ctx, data, &d, true); known || !d.HasError() {
			t.Fatal("conflicting explicitly configured replication fields were accepted")
		}
	}
}

func TestKeyspaceNameChangeAllowsReplacementPlanning(t *testing.T) {
	ctx := t.Context()
	r := NewKeyspaceResource().(resource.ResourceWithModifyPlan)
	for _, changeTablets := range []bool{false, true} {
		t.Run(map[bool]string{false: "rename", true: "rename with new tablet mode"}[changeTablets], func(t *testing.T) {
			seed := emptyResourceState(t, r)
			current := keyspaceTestState(t)
			current.DeletionProtection = types.BoolValue(false)
			var diagnostics diag.Diagnostics
			current.Tablets, diagnostics = types.ObjectValueFrom(ctx, tabletsAttributeTypes, tabletsState{Enabled: types.BoolValue(false)})
			requireDiags(t, diagnostics)
			requireDiags(t, seed.Set(ctx, current))
			plan := tfsdk.Plan(seed)
			requireDiags(t, plan.SetAttribute(ctx, path.Root("name"), "warehouse_v2"))
			if changeTablets {
				requireDiags(t, plan.SetAttribute(ctx, path.Root("tablets").AtName("enabled"), true))
			}
			response := resource.ModifyPlanResponse{Plan: plan}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: seed, Plan: plan}, &response)
			if response.Diagnostics.HasError() {
				t.Fatal("a replacement was incorrectly validated as an in-place keyspace update")
			}
		})
	}
}
