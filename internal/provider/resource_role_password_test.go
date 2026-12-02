package provider

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type rolePasswordFixture struct {
	roleFixture
	passwordWrites    int
	failPasswordWrite bool
}

func (f *rolePasswordFixture) GetRole(ctx context.Context, name string) (cql.Role, bool, error) {
	role, found, err := f.roleFixture.GetRole(ctx, name)
	role.Password = nil
	return role, found, err
}

func (f *rolePasswordFixture) CreateRole(ctx context.Context, role cql.Role) error {
	if f.failPasswordWrite {
		return errors.New("write rejected")
	}
	if role.Password != nil {
		f.passwordWrites++
	}
	return f.roleFixture.CreateRole(ctx, role)
}

func (f *rolePasswordFixture) UpdateRole(ctx context.Context, role cql.Role) error {
	if role.Password != nil {
		f.passwordWrites++
	}
	return f.roleFixture.UpdateRole(ctx, role)
}

func TestRolePasswordStateAndRotation(t *testing.T) {
	ctx := t.Context()
	r := NewRoleResource().(*roleResource)
	f := &rolePasswordFixture{}
	r.client = f
	seed := emptyResourceState(t, r)
	plan := tfsdk.Plan{Schema: seed.Schema}
	model := roleState{Role: types.StringValue("reports"), CanLogin: types.BoolValue(true), IsSuperuser: types.BoolValue(false), MemberOf: types.ListUnknown(types.StringType), Password: types.StringValue("initial-fixture-value")}
	requireDiags(t, plan.Set(ctx, model))
	created := resource.CreateResponse{State: seed}
	initializePrivate(&created)
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
	requireDiags(t, created.Diagnostics)
	assertPasswordState(t, created.State, model.Password)
	if f.passwordWrites != 1 {
		t.Fatal("creation did not set the supplied role password")
	}
	read := resource.ReadResponse{State: created.State, Private: created.Private}
	r.Read(ctx, resource.ReadRequest{State: created.State, Private: created.Private}, &read)
	requireDiags(t, read.Diagnostics)
	assertPasswordState(t, read.State, model.Password)
	stable := resource.UpdateResponse{State: read.State, Private: read.Private}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: read.State, Private: read.Private}, &stable)
	requireDiags(t, stable.Diagnostics)
	if f.passwordWrites != 1 {
		t.Fatal("unchanged password was sent to the database again")
	}
	model.Password = types.StringValue("rotated-fixture-value")
	requireDiags(t, plan.Set(ctx, model))
	rotated := resource.UpdateResponse{State: stable.State, Private: stable.Private}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: stable.State, Private: stable.Private}, &rotated)
	requireDiags(t, rotated.Diagnostics)
	assertPasswordState(t, rotated.State, model.Password)
	if f.passwordWrites != 2 {
		t.Fatal("changed password was not sent to the database")
	}
	model.Password = types.StringNull()
	requireDiags(t, plan.Set(ctx, model))
	unmanaged := resource.UpdateResponse{State: rotated.State, Private: rotated.Private}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: rotated.State, Private: rotated.Private}, &unmanaged)
	requireDiags(t, unmanaged.Diagnostics)
	assertPasswordState(t, unmanaged.State, model.Password)
	if f.passwordWrites != 2 {
		t.Fatal("omitting password must leave the database credential unchanged")
	}
	marker, diagnostics := unmanaged.Private.GetKey(ctx, rolePasswordAppliedKey)
	requireDiags(t, diagnostics)
	if len(marker) != 0 {
		t.Fatal("unmanaged password retained its applied marker")
	}
}

func TestRolePasswordImportAndAdoption(t *testing.T) {
	ctx := t.Context()
	r := NewRoleResource().(*roleResource)
	f := &rolePasswordFixture{roleFixture: roleFixture{role: cql.Role{Name: "reports", Login: true}, exists: true}}
	r.client = f
	imported := resource.ImportStateResponse{State: emptyResourceState(t, r)}
	r.ImportState(ctx, resource.ImportStateRequest{ID: "reports"}, &imported)
	requireDiags(t, imported.Diagnostics)
	read := resource.ReadResponse{State: imported.State}
	r.Read(ctx, resource.ReadRequest{State: imported.State}, &read)
	requireDiags(t, read.Diagnostics)
	assertPasswordState(t, read.State, types.StringNull())
	plan := tfsdk.Plan{Schema: read.State.Schema}
	var desired roleState
	requireDiags(t, read.State.Get(ctx, &desired))
	desired.Password = types.StringValue("adopted-fixture-value")
	requireDiags(t, plan.Set(ctx, desired))
	adopted := resource.UpdateResponse{State: read.State}
	initializePrivate(&adopted)
	r.Update(ctx, resource.UpdateRequest{State: read.State, Plan: plan}, &adopted)
	requireDiags(t, adopted.Diagnostics)
	assertPasswordState(t, adopted.State, desired.Password)
	if f.passwordWrites != 1 {
		t.Fatal("imported role did not apply its first managed password")
	}
}

func assertPasswordState(t *testing.T, state tfsdk.State, expected types.String) {
	t.Helper()
	var password types.String
	requireDiags(t, state.GetAttribute(t.Context(), path.Root("password"), &password))
	if !password.Equal(expected) {
		t.Fatal("role password tracking was not retained correctly in state")
	}
}

func TestRolePasswordSchemaIsSensitiveOptional(t *testing.T) {
	var response resource.SchemaResponse
	NewRoleResource().Schema(t.Context(), resource.SchemaRequest{}, &response)
	password, exists := response.Schema.Attributes["password"]
	if !exists || !password.IsOptional() || !password.IsSensitive() || password.IsRequired() || password.IsComputed() {
		t.Fatal("role password must be an optional sensitive configurable value")
	}
}

func initializePrivate(response any) {
	// The framework RPC server allocates this internal type before calling a resource.
	value := reflect.ValueOf(response).Elem().FieldByName("Private")
	value.Set(reflect.New(value.Type().Elem()))
}

func TestRolePasswordSynthesizedStateRequiresSuccessfulWrite(t *testing.T) {
	ctx := t.Context()
	r := NewRoleResource().(*roleResource)
	f := &rolePasswordFixture{roleFixture: roleFixture{role: cql.Role{Name: "reports", Login: true}, exists: true}}
	r.client = f
	state := emptyResourceState(t, r)
	model := roleState{ID: types.StringValue("reports"), Role: types.StringValue("reports"), CanLogin: types.BoolValue(true), IsSuperuser: types.BoolValue(false), MemberOf: types.ListNull(types.StringType), Password: types.StringValue("desired-fixture-value")}
	requireDiags(t, state.Set(ctx, model))
	read := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &read)
	requireDiags(t, read.Diagnostics)
	assertPasswordState(t, read.State, types.StringNull())
	plan := tfsdk.Plan{Schema: state.Schema}
	requireDiags(t, plan.Set(ctx, model))
	applied := resource.UpdateResponse{State: read.State}
	initializePrivate(&applied)
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: read.State}, &applied)
	requireDiags(t, applied.Diagnostics)
	marker, diagnostics := applied.Private.GetKey(ctx, rolePasswordAppliedKey)
	requireDiags(t, diagnostics)
	if string(marker) != "true" || f.passwordWrites != 1 {
		t.Fatal("successful adoption did not record only a non-secret applied marker")
	}
	confirmed := resource.ReadResponse{State: applied.State, Private: applied.Private}
	r.Read(ctx, resource.ReadRequest{State: applied.State, Private: applied.Private}, &confirmed)
	requireDiags(t, confirmed.Diagnostics)
	assertPasswordState(t, confirmed.State, model.Password)
	f.failPasswordWrite = true
	failed := resource.CreateResponse{State: emptyResourceState(t, r)}
	initializePrivate(&failed)
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &failed)
	if !failed.Diagnostics.HasError() {
		t.Fatal("fixture did not reject the password write")
	}
	marker, diagnostics = failed.Private.GetKey(ctx, rolePasswordAppliedKey)
	requireDiags(t, diagnostics)
	if len(marker) != 0 {
		t.Fatal("failed password write recorded a successful application marker")
	}
}
