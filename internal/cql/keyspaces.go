package cql

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/apache/cassandra-gocql-driver/v2"
)

const (
	NetworkTopologyStrategy = "NetworkTopologyStrategy"
	SimpleStrategy          = "SimpleStrategy"
)

type Replication struct {
	Class             string
	Datacenters       map[string]int64
	ReplicationFactor int64
}

type KeyspaceDefinition struct {
	Name          string
	Replication   Replication
	DurableWrites bool
	Tablets       *bool
}

var keyspaceName = regexp.MustCompile(`^[A-Za-z0-9_]{1,48}$`)

func ValidateKeyspaceName(name string) error {
	if !keyspaceName.MatchString(name) {
		return errors.New("keyspace names must contain 1 to 48 ASCII letters, digits or underscores")
	}
	if lower := strings.ToLower(name); lower == "system" || strings.HasPrefix(lower, "system_") {
		return errors.New("system keyspaces cannot be managed by this resource")
	}
	return nil
}

func (r Replication) Validate() error {
	validFactor := func(value int64) bool { return value > 0 && value <= math.MaxInt32 }
	switch r.Class {
	case NetworkTopologyStrategy:
		if len(r.Datacenters) == 0 || r.ReplicationFactor != 0 {
			return errors.New("NetworkTopologyStrategy requires a nonempty datacenters map and no replication_factor")
		}
		for name, factor := range r.Datacenters {
			if validName(name) != nil || name == "class" || name == "replication_factor" || !validFactor(factor) {
				return errors.New("datacenters must have nonempty UTF-8 names without NUL or reserved replication keys, and positive 32-bit replication factors")
			}
		}
	case SimpleStrategy:
		if len(r.Datacenters) != 0 || !validFactor(r.ReplicationFactor) {
			return errors.New("SimpleStrategy requires a positive 32-bit replication_factor and no datacenters")
		}
	default:
		return errors.New("replication class must be NetworkTopologyStrategy or SimpleStrategy")
	}
	return nil
}

func (k KeyspaceDefinition) Validate() error {
	if err := ValidateKeyspaceName(k.Name); err != nil {
		return err
	}
	if err := k.Replication.Validate(); err != nil {
		return err
	}
	if k.Tablets != nil && *k.Tablets && k.Replication.Class != NetworkTopologyStrategy {
		return errors.New("tablets require NetworkTopologyStrategy")
	}
	return nil
}

func (k KeyspaceDefinition) ValidateUpdate(current KeyspaceDefinition) error {
	if err := k.Validate(); err != nil {
		return err
	}
	if k.Name != current.Name {
		return errors.New("an existing keyspace cannot be renamed")
	}
	if k.Tablets != nil {
		if current.Tablets == nil {
			return errors.New("this database does not expose ScyllaDB tablet configuration")
		}
		if *k.Tablets != *current.Tablets {
			return errors.New("tablet enablement cannot be changed on an existing keyspace; use a separate keyspace for a tablet migration")
		}
	}
	if current.Tablets != nil && *current.Tablets {
		if k.Replication.Class != NetworkTopologyStrategy {
			return errors.New("a tablet keyspace must retain NetworkTopologyStrategy")
		}
		var changes int64
		for name, factor := range current.Replication.Datacenters {
			delta := factor - k.Replication.Datacenters[name]
			if delta < 0 {
				delta = -delta
			}
			changes += delta
		}
		for name, factor := range k.Replication.Datacenters {
			if _, exists := current.Replication.Datacenters[name]; !exists {
				changes += factor
			}
		}
		if changes > 1 {
			return errors.New("tablet keyspaces permit a replication-factor change of one in a single datacenter per update")
		}
	}
	return nil
}

func (r Replication) options() map[string]string {
	options := map[string]string{"class": r.Class}
	if r.Class == SimpleStrategy {
		options["replication_factor"] = strconv.FormatInt(r.ReplicationFactor, 10)
	} else {
		for name, factor := range r.Datacenters {
			options[name] = strconv.FormatInt(factor, 10)
		}
	}
	return options
}

func cqlText(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }

func replicationClause(replication Replication) string {
	options := replication.options()
	entries := make([]string, 0, len(options))
	for _, name := range slices.Sorted(maps.Keys(options)) {
		entries = append(entries, cqlText(name)+": "+cqlText(options[name]))
	}
	return "replication = {" + strings.Join(entries, ", ") + "}"
}

func (k KeyspaceDefinition) createStatement() (string, error) {
	if err := k.Validate(); err != nil {
		return "", err
	}
	options := []string{replicationClause(k.Replication), fmt.Sprintf("durable_writes = %t", k.DurableWrites)}
	if k.Tablets != nil {
		options = append(options, fmt.Sprintf("tablets = {'enabled': %t}", *k.Tablets))
	}
	return "CREATE KEYSPACE " + quoted(k.Name) + " WITH " + strings.Join(options, " AND "), nil
}

func (k KeyspaceDefinition) updateStatement(current KeyspaceDefinition) (string, error) {
	if err := k.ValidateUpdate(current); err != nil {
		return "", err
	}
	var options []string
	if !maps.Equal(k.Replication.options(), current.Replication.options()) {
		options = append(options, replicationClause(k.Replication))
	}
	if k.DurableWrites != current.DurableWrites {
		options = append(options, fmt.Sprintf("durable_writes = %t", k.DurableWrites))
	}
	if len(options) == 0 {
		return "", nil
	}
	return "ALTER KEYSPACE " + quoted(k.Name) + " WITH " + strings.Join(options, " AND "), nil
}

func parseReplication(options map[string]string) (Replication, error) {
	r := Replication{Class: strings.TrimPrefix(options["class"], "org.apache.cassandra.locator.")}
	if r.Class == NetworkTopologyStrategy {
		r.Datacenters = make(map[string]int64, len(options)-1)
	}
	for name, value := range options {
		if name == "class" {
			continue
		}
		factor, err := strconv.ParseInt(value, 10, 32)
		if err != nil {
			return Replication{}, errors.New("database returned an unsupported replication factor")
		}
		switch {
		case r.Class == SimpleStrategy && name == "replication_factor":
			r.ReplicationFactor = factor
		case r.Class == NetworkTopologyStrategy:
			r.Datacenters[name] = factor
		default:
			return Replication{}, errors.New("database returned unsupported replication options")
		}
	}
	if err := r.Validate(); err != nil {
		return Replication{}, errors.New("database returned unsupported replication settings")
	}
	return r, nil
}

func (c *Client) supportsTablets(ctx context.Context) (bool, error) {
	return c.exists(ctx, "SELECT column_name FROM system_schema.columns WHERE keyspace_name = ? AND table_name = ? AND column_name = ?", "system_schema", "scylla_keyspaces", "initial_tablets")
}

func (c *Client) GetKeyspace(ctx context.Context, name string) (KeyspaceDefinition, bool, error) {
	if err := ValidateKeyspaceName(name); err != nil {
		return KeyspaceDefinition{}, false, err
	}
	definition := KeyspaceDefinition{Name: name}
	var replication map[string]string
	err := c.session.Query("SELECT replication, durable_writes FROM system_schema.keyspaces WHERE keyspace_name = ?", name).ScanContext(ctx, &replication, &definition.DurableWrites)
	if errors.Is(err, gocql.ErrNotFound) {
		return KeyspaceDefinition{}, false, nil
	}
	if err != nil {
		return KeyspaceDefinition{}, false, c.queryError("read keyspace", err)
	}
	definition.Replication, err = parseReplication(replication)
	if err != nil {
		return KeyspaceDefinition{}, false, err
	}
	tablets, err := c.supportsTablets(ctx)
	if err != nil {
		return KeyspaceDefinition{}, false, err
	}
	if tablets {
		var initial *int
		err = c.session.Query("SELECT initial_tablets FROM system_schema.scylla_keyspaces WHERE keyspace_name = ?", name).ScanContext(ctx, &initial)
		if err != nil && !errors.Is(err, gocql.ErrNotFound) {
			return KeyspaceDefinition{}, false, c.queryError("read keyspace tablets", err)
		}
		enabled := initial != nil
		definition.Tablets = &enabled
	}
	return definition, true, nil
}

func (c *Client) CreateKeyspace(ctx context.Context, definition KeyspaceDefinition) error {
	query, err := definition.createStatement()
	if err != nil {
		return err
	}
	if definition.Tablets != nil {
		supported, err := c.supportsTablets(ctx)
		if err != nil {
			return err
		}
		if !supported {
			return errors.New("this database does not expose ScyllaDB tablet configuration; omit tablets")
		}
	}
	return c.queryError("create keyspace", c.session.Query(query).ExecContext(ctx))
}

func (c *Client) UpdateKeyspace(ctx context.Context, definition KeyspaceDefinition) error {
	if err := definition.Validate(); err != nil {
		return err
	}
	current, found, err := c.GetKeyspace(ctx, definition.Name)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("the keyspace does not exist")
	}
	query, err := definition.updateStatement(current)
	if err != nil || query == "" {
		return err
	}
	return c.queryError("update keyspace", c.session.Query(query).ExecContext(ctx))
}

func (c *Client) DeleteKeyspace(ctx context.Context, name string) error {
	if err := ValidateKeyspaceName(name); err != nil {
		return err
	}
	return c.queryError("drop keyspace", c.session.Query("DROP KEYSPACE IF EXISTS "+quoted(name)).ExecContext(ctx))
}
