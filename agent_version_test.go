package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOldAgentRequiresRestart(t *testing.T) {
	dir := privateTestDir(t)
	l, err := listenPrivate(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		var q request
		if readJSON(c, &q) == nil {
			writeJSON(c, response{}) // Old agents do not report a version.
		}
	}()
	err = ensureAgent(dir)
	if err == nil || errorKind(err, "") != "agent_version_mismatch" || !strings.Contains(err.Error(), "auth restart") {
		t.Fatal("old agent did not produce a clear restart instruction")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("old-agent test did not finish")
	}
}

func TestAgentHandshakeHonorsDeadline(t *testing.T) {
	dir := privateTestDir(t)
	l, err := listenPrivate(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		var q request
		if readJSON(c, &q) != nil {
			return
		}
		// Observe cancellation closing the socket without responding to ping.
		var one [1]byte
		c.Read(one[:])
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = rpcContext(ctx, dir, request{Op: "ping"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("handshake did not respect deadline: %v", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled handshake left socket open")
	}
}

func TestAgentVersionComparison(t *testing.T) {
	if processVersionError != nil {
		t.Fatal(processVersionError)
	}
	for _, tc := range []struct {
		name      string
		change    func(*response)
		wantError bool
	}{
		{"same", func(*response) {}, false},
		{"no metadata", func(r *response) { r.Agent = nil }, true},
		{"legacy protocol", func(r *response) { r.Version-- }, true},
		{"newer protocol", func(r *response) { r.Version++ }, true},
		{"same release different build", func(r *response) { r.Agent.BuildID = strings.Repeat("a", 64) }, true},
		{"release", func(r *response) { r.Agent.Version += "-other" }, true},
		{"secret protection", func(r *response) { r.Agent.RuntimeSecret = !r.Agent.RuntimeSecret }, true},
		{"missing build", func(r *response) { r.Agent.BuildID = "" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := response{Version: agentProtocolVersion, Agent: &agentInfo{versionInfo: processVersion}}
			tc.change(&r)
			if err := agentVersionError(r); (err != nil) != tc.wantError {
				t.Fatalf("version check: %v", err)
			}
		})
	}
}

func TestAgentRejectsMismatchedClientsBeforeCredentials(t *testing.T) {
	v := newVault()
	now := time.Now()
	v.handle(request{Op: "login", Target: "fixture", Password: []byte("synthetic-credential"), TTL: int64(time.Minute)}, now)
	info := agentInfo{versionInfo: processVersion}
	other := processVersion
	other.BuildID = "other-build"
	for _, client := range []*versionInfo{nil, &other} {
		for _, op := range []string{"login", "get", "inspect", "lock", "forget"} {
			r := handleAgentRequest(v, request{Op: op, Target: "fixture", Client: client, Password: []byte("replacement"), TTL: int64(time.Minute)}, info, now)
			if r.ErrorType != "agent_version_mismatch" || len(r.Password) != 0 {
				t.Fatalf("%s accepted a mismatched/legacy client", op)
			}
			if string(v.grants["fixture"].password) != "synthetic-credential" {
				t.Fatalf("%s changed credentials before version validation", op)
			}
		}
	}
	r := handleAgentRequest(v, request{Op: "get", Target: "fixture", Client: &processVersion}, info, now)
	defer wipe(r.Password)
	if string(r.Password) != "synthetic-credential" {
		t.Fatal("matching client could not use its grant")
	}
	for _, op := range []string{"ping", "status", "stop"} {
		r := handleAgentRequest(v, request{Op: op}, info, now)
		if r.Error != "" || len(r.Password) != 0 {
			t.Fatalf("legacy recovery operation %s unavailable", op)
		}
	}
}

func TestMismatchHandshakeDoesNotSendLoginPassword(t *testing.T) {
	dir := privateTestDir(t)
	l, err := listenPrivate(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	requests := make(chan request, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		var q request
		if readJSON(c, &q) == nil {
			requests <- q
			writeJSON(c, response{Version: agentProtocolVersion})
		}
	}()
	_, err = rpc(dir, request{Op: "login", Target: "fixture", Password: []byte("must-not-be-sent"), TTL: int64(time.Minute)})
	if errorKind(err, "") != "agent_version_mismatch" {
		t.Fatalf("expected mismatch, got %v", err)
	}
	select {
	case q := <-requests:
		if q.Op != "ping" || len(q.Password) != 0 {
			t.Fatal("sent credentials before a successful handshake")
		}
	case <-time.After(time.Second):
		t.Fatal("handshake did not finish")
	}
}
