package cql

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/apache/cassandra-gocql-driver/v2"
)

type Grant struct {
	Role      string
	Target    Target
	Privilege string
}

func (g Grant) validate() error {
	if err := validName(g.Role); err != nil {
		return err
	}
	return g.Target.ValidatePrivilege(g.Privilege)
}

func (c *Client) ListGrants(ctx context.Context, role string, t Target) ([]string, error) {
	if err := validName(role); err != nil {
		return nil, err
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	stmt := "SELECT permissions FROM " + quoted(c.authKeyspace) + ".role_permissions WHERE role = ? AND resource = ?"
	var perms []string
	err := c.session.Query(stmt, role, t.resource()).ScanContext(ctx, &perms)
	if errors.Is(err, gocql.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, c.queryError("read permissions", err)
	}
	return sortedUnique(perms), nil
}

func (c *Client) HasGrant(ctx context.Context, g Grant) (bool, error) {
	if err := g.validate(); err != nil {
		return false, err
	}
	want, err := c.ExpandPrivileges(ctx, g.Target, []string{g.Privilege})
	if err != nil {
		return false, err
	}
	have, err := c.ListGrants(ctx, g.Role, g.Target)
	if err != nil {
		return false, err
	}
	return len(difference(want, have)) == 0, nil
}

func (c *Client) Grant(ctx context.Context, g Grant) error {
	exists, err := c.HasGrant(ctx, g)
	if err != nil || exists {
		return err
	}
	return c.changePermission(ctx, g, true)
}

func (c *Client) Revoke(ctx context.Context, g Grant) error {
	if err := g.validate(); err != nil {
		return err
	}
	want, err := c.ExpandPrivileges(ctx, g.Target, []string{g.Privilege})
	if err != nil {
		return err
	}
	have, err := c.ListGrants(ctx, g.Role, g.Target)
	if err != nil {
		return err
	}
	for _, p := range want {
		if slices.Contains(have, p) {
			return c.changePermission(ctx, g, false)
		}
	}
	return nil
}

func (c *Client) changePermission(ctx context.Context, g Grant, add bool) error {
	if err := g.validate(); err != nil {
		return err
	}
	action, preposition := "REVOKE", "FROM"
	if add {
		action, preposition = "GRANT", "TO"
	}
	q := action + " " + g.Privilege + " ON " + g.Target.clause() + " " + preposition + " " + quoted(g.Role)
	return c.queryError("change permissions", c.session.Query(q).ExecContext(ctx))
}

func (c *Client) GetBindings(ctx context.Context, t Target) (map[string][]string, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	// Partition keys remain discoverable after a partial REVOKE even when the reverse index no longer lists the role.
	rows := c.session.Query("SELECT DISTINCT role FROM " + quoted(c.authKeyspace) + ".role_permissions").IterContext(ctx)
	var roles []string
	var role string
	for rows.Scan(&role) {
		roles = append(roles, role)
	}
	if err := rows.Close(); err != nil {
		return nil, c.queryError("list permission roles", err)
	}
	bindings := make(map[string][]string)
	for _, role := range roles {
		perms, err := c.ListGrants(ctx, role, t)
		if err != nil {
			if c.passwordMode {
				return nil, err
			}
			return nil, fmt.Errorf("read permissions for role %q: %w", role, err)
		}
		if len(perms) > 0 {
			bindings[role] = perms
		}
	}
	return bindings, nil
}

func (c *Client) ReconcileBindings(ctx context.Context, t Target, bindings map[string][]string) error {
	if err := t.Validate(); err != nil {
		return err
	}
	desired := make(map[string][]string, len(bindings))
	for role, permissions := range bindings {
		if err := validName(role); err != nil {
			return err
		}
		expanded, err := c.ExpandPrivileges(ctx, t, permissions)
		if err != nil {
			return fmt.Errorf("role %q: %w", role, err)
		}
		desired[role] = expanded
	}
	actual, err := c.GetBindings(ctx, t)
	if err != nil {
		return err
	}
	additions, removals, err := bindingChanges(t, desired, actual)
	if err != nil {
		return c.queryError("compare database permissions", err)
	}
	for _, g := range additions {
		if err := c.changePermission(ctx, g, true); err != nil {
			return fmt.Errorf("grant %s to %q: %w", g.Privilege, g.Role, err)
		}
	}
	for _, g := range removals {
		if err := c.changePermission(ctx, g, false); err != nil {
			if c.passwordMode {
				return err
			}
			return fmt.Errorf("revoke %s from %q: %w", g.Privilege, g.Role, err)
		}
	}
	return nil
}

func bindingChanges(t Target, desired, actual map[string][]string) ([]Grant, []Grant, error) {
	delta := func(left, right map[string][]string) ([]Grant, error) {
		var result []Grant
		for _, role := range slices.Sorted(maps.Keys(left)) {
			for _, p := range difference(left[role], right[role]) {
				g := Grant{Role: role, Target: t, Privilege: p}
				if err := g.validate(); err != nil {
					return nil, err
				}
				result = append(result, g)
			}
		}
		return result, nil
	}
	add, err := delta(desired, actual)
	if err != nil {
		return nil, nil, err
	}
	remove, err := delta(actual, desired)
	return add, remove, err
}
