package main

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the real bridge socket and RPC handshake with a fixture agent. A
// rejected request must not reach the agent, even when credentials are available.
func TestBridgeCommandGrants(t *testing.T) {
	dir := privateTestDir(t)
	agent, err := listenPrivate(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var gets atomic.Int32
	var beforeGet atomic.Pointer[func()]
	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		for {
			c, err := agent.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(2 * time.Second))
			var q request
			if readJSON(c, &q) == nil {
				r := response{Version: agentProtocolVersion, Agent: &agentInfo{versionInfo: processVersion}}
				if q.Op == "get" {
					gets.Add(1)
					if hook := beforeGet.Load(); hook != nil {
						(*hook)()
					}
					if q.Target == "fixture" {
						r.Password = []byte("fixture-password")
					}
				}
				writeJSON(c, r)
			}
			c.Close()
		}
	}()
	t.Cleanup(func() { agent.Close(); <-agentDone })

	grant := &bridgeGrant{}
	l, err := listenPrivate(filepath.Join(dir, "bridge.sock"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { serveBridge(l, dir, "fixture", grant); close(done) }()
	t.Cleanup(func() { l.Close(); <-done })
	call := func(q passwordRequest) response {
		t.Helper()
		c, err := net.Dial("unix", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if err := writeJSON(c, q); err != nil {
			t.Fatal(err)
		}
		var r response
		if err := readJSON(c, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	deny := func(q passwordRequest, kind string) {
		t.Helper()
		before := gets.Load()
		r := call(q)
		if r.ErrorType != kind || len(r.Password) != 0 || gets.Load() != before {
			t.Fatalf("request was not rejected before credential lookup: type=%s", r.ErrorType)
		}
	}
	begin := func(ctx context.Context, id string) string {
		t.Helper()
		token, err := grant.begin(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	q := passwordRequest{ID: strings.Repeat("a", 32), CommandID: "first"}
	deny(q, "password_grant_denied") // idle connection
	if r := call(passwordRequest{Op: "probe"}); !r.OK || gets.Load() != 0 {
		t.Fatal("password-free forwarding probe failed")
	}
	token := begin(context.Background(), "first")
	deny(q, "password_grant_denied") // missing capability
	q.Token = strings.Repeat("0", 64)
	deny(q, "password_grant_denied")
	q.Token, q.CommandID = token, "other-command"
	deny(q, "password_grant_denied")
	q.CommandID = "first"
	if r := call(q); string(r.Password) != "fixture-password" || r.Error != "" {
		t.Fatalf("authorized delivery failed: %s", r.ErrorType)
	}
	deny(q, "password_retry_refused")
	q.ID = strings.Repeat("b", 32)
	if r := call(q); string(r.Password) != "fixture-password" {
		t.Fatal("a second sudo invocation in the same command must work")
	}
	grant.revoke()
	q.ID = strings.Repeat("c", 32)
	deny(q, "password_grant_denied")
	newToken := begin(context.Background(), "second")
	deny(q, "password_grant_denied") // previous command
	q.CommandID = "second"
	deny(q, "password_grant_denied") // previous capability
	q.Token = newToken
	grant.mu.Lock()
	grant.expires = time.Now().Add(-time.Second)
	grant.mu.Unlock()
	deny(q, "password_grant_denied")
	ctx, cancel := context.WithCancel(context.Background())
	q.Token = begin(ctx, "second")
	cancel()
	deny(q, "password_grant_denied")
	ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	q.Token = begin(ctx, "second")
	deny(q, "password_grant_denied")
	// Even another connection using the same command ID has a different token.
	other := &bridgeGrant{}
	defer other.revoke()
	otherToken, err := other.begin(context.Background(), "second")
	if err != nil {
		t.Fatal(err)
	}
	begin(context.Background(), "second")
	q.Token = otherToken
	deny(q, "password_grant_denied")

	// Cancel the parent or revoke after the gate accepts a request, while the
	// agent is still looking up its password. Neither may deliver a password.
	for _, revoke := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		q.Token = begin(ctx, "second")
		hook := func() {
			if revoke {
				grant.revoke()
			} else {
				cancel()
			}
		}
		beforeGet.Store(&hook)
		c, err := net.Dial("unix", l.Addr().String())
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if err := writeJSON(c, q); err != nil {
			c.Close()
			cancel()
			t.Fatal(err)
		}
		var r response
		err = readJSON(c, &r)
		c.Close()
		cancel()
		if len(r.Password) != 0 || (err == nil && r.Error == "") {
			t.Fatal("cancellation during credential lookup delivered a password")
		}
		grant.revoke()
	}
}
