package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVaultLifecycle(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v := newVault()
	login := func(target, password string, ttl time.Duration) {
		t.Helper()
		r := v.handle(request{Op: "login", Target: target, Password: []byte(password), TTL: int64(ttl)}, now)
		if r.Error != "" {
			t.Fatal(r.Error)
		}
	}
	login("user@host:22", "fixture-secret", time.Minute)
	old := v.grants["user@host:22"].password
	login("user@host:22", "replacement", time.Minute)
	if !bytes.Equal(old, make([]byte, len(old))) {
		t.Fatal("replaced credential was not cleared")
	}
	r := v.handle(request{Op: "get", Target: "user@host:22"}, now)
	if string(r.Password) != "replacement" {
		t.Fatal("grant did not return the replacement")
	}
	wipe(r.Password)
	if r := v.handle(request{Op: "get", Target: "other@host:22"}, now); r.Error == "" {
		t.Fatal("credential crossed account boundary")
	}
	status := v.handle(request{Op: "status"}, now)
	encoded, _ := json.Marshal(status)
	if len(status.Grants) != 1 || bytes.Contains(encoded, []byte("replacement")) || len(status.Password) != 0 {
		t.Fatal("status exposed a password or omitted the grant")
	}
	old = v.grants["user@host:22"].password
	if r := v.handle(request{Op: "get", Target: "user@host:22"}, now.Add(time.Minute)); r.Error == "" {
		t.Fatal("expired grant remained usable")
	}
	if !bytes.Equal(old, make([]byte, len(old))) || len(v.grants["user@host:22"].password) != 0 {
		t.Fatal("expired password was not cleared")
	}
	v = newVault()
	login("a", "one", time.Minute)
	login("b", "two", time.Minute)
	v.handle(request{Op: "lock", Target: "a"}, now)
	if len(v.grants["a"].password) != 0 || len(v.grants["b"].password) == 0 {
		t.Fatal("targeted lock did not block the target or affected another credential")
	}
	old = v.grants["b"].password
	v.handle(request{Op: "stop"}, now)
	if len(v.grants) != 0 || !bytes.Equal(old, make([]byte, len(old))) {
		t.Fatal("stop did not clear credentials")
	}
}

func TestDefaultPasswordAndOverrides(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v := newVault()
	put := func(target, password string, ttl time.Duration) {
		t.Helper()
		if r := v.handle(request{Op: "login", Target: target, Password: []byte(password), TTL: int64(ttl)}, now); r.Error != "" {
			t.Fatal(r.Error)
		}
	}
	get := func(target, want string, at time.Time) {
		t.Helper()
		r := v.handle(request{Op: "get", Target: target}, at)
		defer wipe(r.Password)
		if want == "" {
			if r.Error == "" || len(r.Password) != 0 {
				t.Fatal("expected password delivery to be denied")
			}
		} else if r.Error != "" || string(r.Password) != want {
			t.Fatal("wrong credential source selected")
		}
	}
	put(defaultTarget, "default-fixture", time.Hour)
	get("user@host-a:22", "default-fixture", now)
	get("another@host-b:2222", "default-fixture", now)
	put("special@host:22", "host-fixture", time.Minute)
	get("special@host:22", "host-fixture", now)
	old := v.grants["special@host:22"].password
	get("special@host:22", "", now.Add(time.Minute))
	if !bytes.Equal(old, make([]byte, len(old))) {
		t.Fatal("expired override's password was not cleared")
	}
	status := v.handle(request{Op: "status"}, now.Add(time.Minute))
	blocked := false
	for _, g := range status.Grants {
		if g.Target == "special@host:22" {
			blocked = g.Blocked
		}
	}
	if !blocked {
		t.Fatal("expired override was not visible as blocked")
	}
	v.handle(request{Op: "forget", Target: "special@host:22"}, now.Add(time.Minute))
	get("special@host:22", "default-fixture", now.Add(time.Minute))
	v.handle(request{Op: "lock", Target: "user@host-a:22"}, now)
	get("user@host-a:22", "", now)
	put(defaultTarget, "new-default-fixture", 2*time.Hour)
	get("user@host-a:22", "", now)
	get("another@host-b:2222", "new-default-fixture", now)
	v.handle(request{Op: "forget", Target: "user@host-a:22"}, now)
	get("user@host-a:22", "new-default-fixture", now)
	put("special@host:22", "host-fixture", 3*time.Hour)
	v.handle(request{Op: "lock", Target: defaultTarget}, now)
	get("special@host:22", "host-fixture", now)
	get("another@host-b:2222", "", now)
	put(defaultTarget, "short-default-fixture", time.Minute)
	get("another@host-b:2222", "", now.Add(time.Minute))
	get("special@host:22", "host-fixture", now.Add(time.Minute))
	v.handle(request{Op: "lock"}, now)
	if len(v.grants) != 0 {
		t.Fatal("lock --all did not clear all credentials and overrides")
	}
}

func TestVaultValidationAndConcurrency(t *testing.T) {
	v := newVault()
	for _, q := range []request{
		{Op: "login", Target: "a", Password: []byte("a"), TTL: -1},
		{Op: "login", Target: "a", Password: []byte("a"), TTL: int64(25 * time.Hour)},
		{Op: "login", Target: "a", Password: []byte("a\nb"), TTL: 1},
		{Op: "login", Target: "a", TTL: 1},
		{Op: "unknown"},
	} {
		if v.handle(q, time.Now()).Error == "" {
			t.Fatalf("accepted invalid request with operation %s", q.Op)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, op := range []string{"login", "get", "status", "lock"} {
				r := v.handle(request{Op: op, Target: "a", Password: []byte("fixture"), TTL: int64(time.Minute)}, time.Now())
				wipe(r.Password)
			}
		}()
	}
	wg.Wait()
}

func TestAuthorizationMetadataAndErrorKinds(t *testing.T) {
	v := newVault()
	now := time.Now()
	v.handle(request{Op: "login", Target: defaultTarget, Password: []byte("fixture"), TTL: int64(time.Second)}, now)
	r := v.handle(request{Op: "inspect", Target: "user@host:22"}, now)
	if r.Source != "default" || len(r.Password) != 0 || r.Error != "" {
		t.Fatal("metadata inspection exposed a password or lost the source")
	}
	r = v.handle(request{Op: "get", Target: "user@host:22"}, now.Add(time.Second))
	if r.ErrorType != "authorization_expired" || r.Source != "default" || len(r.Password) != 0 {
		t.Fatal("default expiry was not classified correctly")
	}
	v.handle(request{Op: "lock", Target: "user@host:22"}, now)
	r = v.handle(request{Op: "get", Target: "user@host:22"}, now)
	if r.ErrorType != "authorization_blocked" || r.Source != "host" {
		t.Fatal("host exclusion was not classified correctly")
	}
}

func TestPrivateRuntimeDirectory(t *testing.T) {
	longTemp := filepath.Join(t.TempDir(), strings.Repeat("x", 100))
	if err := os.Mkdir(longTemp, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", longTemp)
	dir := privateTestDir(t)
	t.Setenv("SSH_SUDO_RUNTIME_DIR", dir)
	if _, err := runtimeDir(); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0755)
	if _, err := runtimeDir(); err == nil {
		t.Fatal("accepted world-readable runtime directory")
	}
	os.Chmod(dir, 0700)
	link := filepath.Join(privateTestDir(t), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_SUDO_RUNTIME_DIR", link)
	if _, err := runtimeDir(); err == nil {
		t.Fatal("accepted symlink runtime directory")
	}
}

func TestProtocolBoundsAndBridgeRetry(t *testing.T) {
	var q request
	if err := readJSON(strings.NewReader(strings.Repeat("x", maxMessage)+"\n"), &q); err == nil {
		t.Fatal("accepted oversized message")
	}
	// This bridge has no agent. It must return an error, never an empty password,
	// and must refuse an automatic retry even after the first request failed.
	dir := privateTestDir(t)
	path := filepath.Join(dir, "bridge.sock")
	l, err := listenPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	grant := &bridgeGrant{}
	token, err := grant.begin(context.Background(), "command")
	if err != nil {
		t.Fatal(err)
	}
	go serveBridge(l, dir, "a", grant)
	for i := 0; i < 2; i++ {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		writeJSON(c, passwordRequest{ID: strings.Repeat("a", 32), CommandID: "command", Token: token})
		var r response
		err = readJSON(c, &r)
		c.Close()
		if err != nil || r.Error == "" || len(r.Password) != 0 {
			t.Fatalf("invalid denial response: error=%v", err)
		}
		if i == 1 && !strings.Contains(r.Error, "retry refused") {
			t.Fatal("retry was not refused")
		}
	}
}
