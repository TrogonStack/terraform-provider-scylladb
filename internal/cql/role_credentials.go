package cql

import (
	"context"
	"crypto/subtle"
	"errors"
	"sync/atomic"
	"time"
)

func (c *Client) validateRoleCredentials(role Role) error {
	if c.authenticatedRole == "" || role.Name != c.authenticatedRole {
		return nil
	}
	if !role.Login {
		return errors.New("cannot disable login for the active provider identity; use an independent management identity")
	}
	if role.Password == nil {
		return nil
	}
	if c.connection.RotationPasswordFile == "" {
		return errors.New("rotating the active provider identity requires a separate rotation_password_file for interrupted-handover recovery")
	}
	next, err := readCredential(c.connection.RotationPasswordFile, "rotation_password_file")
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(next), []byte(*role.Password)) != 1 {
		return errors.New("the managed identity password must match rotation_password_file before credential handover")
	}
	return nil
}

func (c *Client) verifyRoleCredentials(ctx context.Context, role Role) error {
	if role.Password == nil || c.authenticatedRole == "" || role.Name != c.authenticatedRole {
		return nil
	}
	cfg := c.connection
	cfg.PasswordFile = cfg.RotationPasswordFile
	cfg.RotationPasswordFile = ""
	identity, password := role.Name, *role.Password
	verification, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	backoff := 250 * time.Millisecond
	failure := errors.New("could not verify the rotated management credential; keep the current and rotation credential files available for recovery")
	for {
		var rejected atomic.Bool
		verified, err := open(verification, cfg, sessionOptions{rejected: &rejected, identity: &identity, password: &password})
		if err == nil {
			if c.passwordAuth != nil {
				c.passwordAuth.setPassword(password)
			}
			verified.Close()
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if verification.Err() != nil || !rejected.Load() {
			return failure
		}
		timer := time.NewTimer(backoff)
		select {
		case <-verification.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return failure
		case <-timer.C:
			backoff = min(2*backoff, time.Second)
		}
	}
}

func (c *Client) validateRoleDeletion(name string) error {
	if c.authenticatedRole != "" && name == c.authenticatedRole {
		return errors.New("cannot delete the active provider identity; use an independent management identity")
	}
	return nil
}
