package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCLIReplacesMismatchedAgent(t *testing.T) {
	bin := buildCLI(t)
	updated := buildCLIVersion(t, "test-updated")
	dir := privateTestDir(t)
	env := testEnv(dir)
	t.Cleanup(func() { cliCommand(t, bin, env, "", "auth", "stop") })
	config := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(config, []byte("Host fixture\n HostName 127.0.0.1\n User fixture\n Port 2222\n"), 0600); err != nil {
		t.Fatal(err)
	}
	terminalDriver(t, bin, env, "default-login", config, "old-synthetic-password")
	if out, stderr, code := cliCommand(t, bin, env, "", "auth", "lock", "-F", config, "fixture"); code != 0 {
		t.Fatalf("prepare override: %s %s", out, stderr)
	}
	old, err := rawRPC(dir, request{Op: "status"})
	if err != nil || old.Agent == nil || len(old.Grants) != 2 {
		t.Fatalf("old agent metadata: %+v %v", old, err)
	}
	if err := os.Rename(updated, bin); err != nil {
		t.Fatal(err)
	}
	if out, stderr, code := cliCommand(t, bin, env, "", "--version"); code != 0 || !strings.Contains(out, "test-updated") || stderr != "" {
		t.Fatalf("version flag: %d %s %s", code, out, stderr)
	}
	if out, stderr, code := cliCommand(t, bin, env, "", "auth", "status"); code != 0 || !strings.Contains(out, "Update required:") || !strings.Contains(out, "auth restart") || !strings.Contains(out, "--restart-agent") {
		t.Fatalf("missing update guidance: %d %s %s", code, out, stderr)
	}
	out, stderr, code := cliCommand(t, bin, env, "", "exec", "--json", "-F", config, "fixture", "sudo true")
	var result executionResult
	if err := json.Unmarshal([]byte(out), &result); err != nil || code != 255 || result.ErrorType != "agent_version_mismatch" {
		t.Fatalf("structured mismatch: %v code=%d %s %s", err, code, out, stderr)
	}
	before, err := rawRPC(dir, request{Op: "status"})
	if err != nil || before.Agent == nil || before.Agent.PID != old.Agent.PID || before.Agent.BuildID != old.Agent.BuildID || len(before.Grants) != 2 {
		t.Fatal("update detection replaced the agent or cleared credentials without an explicit restart")
	}
	terminalDriver(t, bin, env, "default-login-restart", config, "new-synthetic-password")
	after, err := rawRPC(dir, request{Op: "status"})
	if err != nil || after.Agent == nil || after.Agent.Version != "test-updated" || after.Agent.PID == old.Agent.PID || after.Agent.BuildID == old.Agent.BuildID || len(after.Grants) != 1 || after.Grants[0].Target != defaultTarget {
		t.Fatalf("login did not replace agent/clear old overrides: %+v %v", after, err)
	}
	if out, stderr, code := cliCommand(t, bin, env, "", "auth", "status"); code != 0 || strings.Contains(out, "Update required:") || strings.Contains(out+stderr, "synthetic-password") {
		t.Fatalf("updated agent status: %d %s %s", code, out, stderr)
	}
	// An opt-in login only restarts on a mismatch, preserving same-build grants.
	terminalDriver(t, bin, env, "default-login-restart", config, "same-build-synthetic-password")
	same, err := rawRPC(dir, request{Op: "status"})
	if err != nil || same.Agent == nil || same.Agent.PID != after.Agent.PID {
		t.Fatal("same-build login unnecessarily restarted the agent")
	}
	if out, stderr, code := cliCommand(t, bin, env, "", "auth", "restart"); code != 0 || !strings.Contains(out, "All previous passwords") {
		t.Fatalf("explicit restart: %d %s %s", code, out, stderr)
	}
	empty, err := rawRPC(dir, request{Op: "status"})
	if err != nil || empty.Agent == nil || empty.Agent.PID == after.Agent.PID || len(empty.Grants) != 0 {
		t.Fatal("explicit restart did not create an empty current agent")
	}
	cliCommand(t, bin, env, "", "auth", "stop")
	if out, stderr, code := cliCommand(t, bin, env, "", "auth", "restart"); code != 0 {
		t.Fatalf("restart with no agent: %d %s %s", code, out, stderr)
	}
}

func TestCLIUpdatesLegacyAgent(t *testing.T) {
	bin := buildCLI(t)
	dir := privateTestDir(t)
	env := testEnv(dir)
	t.Cleanup(func() { cliCommand(t, bin, env, "", "auth", "stop") })
	lock, err := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	l, err := listenPrivate(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(time.Second))
			var q request
			if readJSON(c, &q) != nil {
				c.Close()
				continue
			}
			writeJSON(c, response{Version: 3}) // Legacy agents ignore the new metadata.
			c.Close()
			if q.Op == "stop" {
				l.Close()
				lock.Close()
				return
			}
		}
	}()
	if out, stderr, code := cliCommand(t, bin, env, "", "auth", "status"); code != 0 || !strings.Contains(out, "unknown build (protocol 3)") || !strings.Contains(out, "Update required:") {
		t.Fatalf("legacy status: %d %s %s", code, out, stderr)
	}
	if out, stderr, code := cliCommand(t, bin, env, "", "auth", "restart"); code != 0 {
		t.Fatalf("legacy replacement: %d %s %s", code, out, stderr)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("legacy agent was not stopped")
	}
	r, err := rawRPC(dir, request{Op: "ping"})
	if err != nil || r.Version != agentProtocolVersion || r.Agent == nil {
		t.Fatalf("new agent metadata unavailable: %+v %v", r, err)
	}
}
