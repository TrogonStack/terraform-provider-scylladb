package cql

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/apache/cassandra-gocql-driver/v2"
)

type Role struct {
	Name             string
	Login, Superuser bool
	MemberOf         []string
	Password         *string
}

func validName(name string) error {
	if name == "" || strings.ContainsRune(name, 0) || !utf8.ValidString(name) {
		return errors.New("expected a nonempty UTF-8 name without NUL")
	}
	return nil
}

func quoted(name string) string { return "\"" + strings.ReplaceAll(name, "\"", "\"\"") + "\"" }

func (c *Client) GetRole(ctx context.Context, name string) (Role, bool, error) {
	if err := validName(name); err != nil {
		return Role{}, false, err
	}
	r := Role{Name: name}
	q := "SELECT can_login, is_superuser, member_of FROM " + quoted(c.authKeyspace) + ".roles WHERE role = ?"
	err := c.session.Query(q, name).ScanContext(ctx, &r.Login, &r.Superuser, &r.MemberOf)
	if errors.Is(err, gocql.ErrNotFound) {
		return Role{}, false, nil
	}
	if err != nil {
		return Role{}, false, c.queryError("read role", err)
	}
	slices.Sort(r.MemberOf)
	return r, true, nil
}

func (c *Client) CreateRole(ctx context.Context, role Role) error {
	if err := validRole(role); err != nil {
		return err
	}
	if err := c.validateRoleCredentials(role); err != nil {
		return err
	}
	q := fmt.Sprintf("CREATE ROLE %s WITH LOGIN = %t AND SUPERUSER = %t", quoted(role.Name), role.Login, role.Superuser)
	if role.Password != nil {
		q += " AND PASSWORD = " + cqlText(*role.Password)
	}
	if err := c.session.Query(q).ExecContext(ctx); err != nil {
		return c.queryError("create role", err)
	}
	return c.verifyRoleCredentials(ctx, role)
}

func (c *Client) UpdateRole(ctx context.Context, role Role) error {
	if err := validRole(role); err != nil {
		return err
	}
	if err := c.validateRoleCredentials(role); err != nil {
		return err
	}
	current, exists, err := c.GetRole(ctx, role.Name)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("role %q does not exist", role.Name)
	}
	var options []string
	if role.Login != current.Login {
		options = append(options, fmt.Sprintf("LOGIN = %t", role.Login))
	}
	if role.Superuser != current.Superuser {
		options = append(options, fmt.Sprintf("SUPERUSER = %t", role.Superuser))
	}
	if role.Password != nil {
		options = append(options, "PASSWORD = "+cqlText(*role.Password))
	}
	if len(options) > 0 {
		q := "ALTER ROLE " + quoted(role.Name) + " WITH " + strings.Join(options, " AND ")
		if err := c.session.Query(q).ExecContext(ctx); err != nil {
			return c.queryError("update role", err)
		}
	}
	return c.verifyRoleCredentials(ctx, role)
}

func validRole(role Role) error {
	if err := validName(role.Name); err != nil {
		return err
	}
	if role.Password != nil {
		password := *role.Password
		if password == "" || len(password) > 64*1024 || !utf8.ValidString(password) || strings.ContainsRune(password, 0) {
			return errors.New("role password must contain nonempty UTF-8 without NUL and at most 64 KiB")
		}
	}
	return nil
}

func sortedUnique(names []string) []string {
	result := slices.Clone(names)
	slices.Sort(result)
	return slices.Compact(result)
}

func difference(left, right []string) []string {
	var result []string
	for _, name := range sortedUnique(left) {
		if !slices.Contains(right, name) {
			result = append(result, name)
		}
	}
	return result
}

func (c *Client) DeleteRole(ctx context.Context, name string) error {
	if err := validName(name); err != nil {
		return err
	}
	if err := c.validateRoleDeletion(name); err != nil {
		return err
	}
	return c.queryError("drop role", c.session.Query("DROP ROLE IF EXISTS "+quoted(name)).ExecContext(ctx))
}
