package cql

import (
	"bytes"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestLivePasswordAuthenticatorKeepsPerConnectionSnapshots(t *testing.T) {
	authenticator := newLivePasswordAuthenticator("fixture_user", "fixture-before")
	class := []byte("org.apache.cassandra.auth.PasswordAuthenticator")
	before, negotiated, err := authenticator.Challenge(class)
	if err != nil || negotiated.Success(nil) != nil {
		t.Fatal("initial password snapshot did not preserve successful negotiation")
	}
	authenticator.setPassword("fixture-after")
	after, negotiated, err := authenticator.Challenge(class)
	if err != nil || negotiated.Success(nil) != nil {
		t.Fatal("updated password snapshot did not preserve successful negotiation")
	}
	if !bytes.Equal(before, []byte("\x00fixture_user\x00fixture-before")) || !bytes.Equal(after, []byte("\x00fixture_user\x00fixture-after")) {
		t.Fatal("a new connection did not use the updated immutable credential snapshot")
	}
	if err := authenticator.Success(nil); err == nil {
		t.Fatal("shared authenticator accepted success without a per-connection challenge")
	}
	if _, _, err := authenticator.Challenge([]byte("unsupported")); err == nil || strings.Contains(err.Error(), "fixture-after") {
		t.Fatal("unsupported authentication mode succeeded or disclosed the current credential")
	}
}

func TestLivePasswordAuthenticatorConcurrentChallengesAndUpdates(t *testing.T) {
	authenticator := newLivePasswordAuthenticator("fixture_user", "fixture-before")
	start := make(chan struct{})
	var failures atomic.Bool
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			<-start
			for range 200 {
				token, negotiated, err := authenticator.Challenge([]byte("org.apache.cassandra.auth.PasswordAuthenticator"))
				if err != nil || negotiated.Success(nil) != nil {
					failures.Store(true)
					continue
				}
				parts := bytes.Split(token, []byte{0})
				if len(parts) != 3 || string(parts[1]) != "fixture_user" || string(parts[2]) != "fixture-before" && string(parts[2]) != "fixture-after" {
					failures.Store(true)
				}
			}
		})
	}
	workers.Go(func() {
		<-start
		for range 200 {
			authenticator.setPassword("fixture-after")
			authenticator.setPassword("fixture-before")
		}
	})
	close(start)
	workers.Wait()
	if failures.Load() {
		t.Fatal("concurrent authentication observed a torn credential or changed identity")
	}
}
