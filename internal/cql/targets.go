package cql

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	AllKeyspaces   = "ALL KEYSPACES"
	Keyspace       = "KEYSPACE"
	Table          = "TABLE"
	AllPermissions = "ALL PERMISSIONS"
)

type Target struct{ Kind, Keyspace, Table string }

func (t Target) Validate() error {
	switch t.Kind {
	case AllKeyspaces:
		if t.Keyspace != "" || t.Table != "" {
			return errors.New("ALL KEYSPACES takes no keyspace or table name")
		}
	case Keyspace:
		if t.Table != "" {
			return errors.New("KEYSPACE takes no table name")
		}
		return validateResourceName(t.Keyspace)
	case Table:
		if err := validateResourceName(t.Keyspace); err != nil {
			return fmt.Errorf("keyspace: %w", err)
		}
		return validateResourceName(t.Table)
	default:
		return fmt.Errorf("unknown data target kind %q", t.Kind)
	}
	return nil
}

func validateResourceName(name string) error {
	if err := validName(name); err != nil {
		return err
	}
	// The authorization tables serialize path segments with '/' and Cassandra reserves '*' for all tables.
	if strings.Contains(name, "/") || name == "*" {
		return errors.New("resource names cannot contain '/' or equal '*'")
	}
	return nil
}

func (t Target) resource() string {
	switch t.Kind {
	case Table:
		return "data/" + t.Keyspace + "/" + t.Table
	case Keyspace:
		return "data/" + t.Keyspace
	default:
		return "data"
	}
}

func (t Target) clause() string {
	switch t.Kind {
	case Table:
		return "TABLE " + quoted(t.Keyspace) + "." + quoted(t.Table)
	case Keyspace:
		return "KEYSPACE " + quoted(t.Keyspace)
	default:
		return AllKeyspaces
	}
}

func (c *Client) TargetExists(ctx context.Context, t Target) (bool, error) {
	if err := t.Validate(); err != nil {
		return false, err
	}
	switch t.Kind {
	case AllKeyspaces:
		return true, nil
	case Keyspace:
		return c.exists(ctx, "SELECT keyspace_name FROM system_schema.keyspaces WHERE keyspace_name = ?", t.Keyspace)
	default:
		return c.exists(ctx, "SELECT table_name FROM system_schema.tables WHERE keyspace_name = ? AND table_name = ?", t.Keyspace, t.Table)
	}
}

func (t Target) ValidatePrivilege(privilege string) error {
	if err := t.Validate(); err != nil {
		return err
	}
	switch privilege {
	case AllPermissions, "ALTER", "AUTHORIZE", "DROP", "MODIFY", "SELECT", "UNMASK", "SELECT_MASKED":
		return nil
	case "CREATE":
		if t.Kind != Table {
			return nil
		}
	case "VECTOR_SEARCH_INDEXING", "TEXT_SEARCH_INDEXING", "PATTERN_SEARCH_INDEXING":
		if t.Kind == AllKeyspaces {
			return nil
		}
	}
	return fmt.Errorf("privilege %q does not apply to %s", privilege, t.Kind)
}

func (c *Client) ExpandPrivileges(ctx context.Context, t Target, privileges []string) ([]string, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	for _, p := range privileges {
		if err := t.ValidatePrivilege(p); err != nil {
			return nil, err
		}
	}
	if !slices.Contains(privileges, AllPermissions) {
		return sortedUnique(privileges), nil
	}

	scylla, err := c.TargetExists(ctx, Target{Kind: Table, Keyspace: "system", Table: "versions"})
	if err != nil {
		return nil, err
	}
	versionQuery := "SELECT release_version FROM system.local WHERE key = ?"
	if scylla {
		versionQuery = "SELECT version FROM system.versions WHERE key = ?"
	}
	var version string
	if err := c.session.Query(versionQuery, "local").ScanContext(ctx, &version); err != nil {
		return nil, c.queryError("read database version", err)
	}
	all, err := nativePermissions(t, scylla, version)
	if err != nil {
		return nil, c.queryError("resolve database privileges", err)
	}
	for _, p := range privileges {
		if p != AllPermissions {
			all = append(all, p)
		}
	}
	return sortedUnique(all), nil
}

func nativePermissions(t Target, scylla bool, version string) ([]string, error) {
	permissions := []string{"ALTER", "AUTHORIZE", "DROP", "MODIFY", "SELECT"}
	if t.Kind != Table {
		permissions = append(permissions, "CREATE")
	}
	switch {
	case scylla && (version == "2026.1.15" || strings.HasPrefix(version, "2026.1.15-")):
		// Scylla allows an explicit vector-index grant but excludes it from its native ALL set.
	case !scylla && version == "5.0.9":
		permissions = append(permissions, "SELECT_MASKED", "UNMASK")
	default:
		return nil, fmt.Errorf("ALL PERMISSIONS expansion is unknown for database version %q; enumerate the desired privileges", version)
	}
	slices.Sort(permissions)
	return permissions, nil
}
