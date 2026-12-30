package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildCLI(t *testing.T) string {
	return buildCLIVersion(t, "")
}

func buildCLIVersion(t *testing.T, version string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "ssh-sudo")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	args := []string{"build", "-buildvcs=false", "-race", "-o", bin}
	if version != "" {
		args = append(args, "-ldflags", "-X main.version="+version)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), append(args, ".")...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, out)
	}
	return bin
}

func privateTestDir(t *testing.T) string {
	t.Helper()
	// macOS's default TMPDIR can leave too little room for Unix socket names.
	dir, err := os.MkdirTemp("/tmp", "ssh-sudo-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func testEnv(dir string) []string {
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "SSH_SUDO_RUNTIME_DIR=") && !strings.HasPrefix(e, "SSH_SUDO_AUDIT_DIR=") && !strings.HasPrefix(e, "BASH_ENV=") && !strings.HasPrefix(e, "ENV=") {
			env = append(env, e)
		}
	}
	return append(env, "SSH_SUDO_RUNTIME_DIR="+dir, "SSH_SUDO_AUDIT_DIR="+filepath.Join(dir, "audit"))
}

func cliCommand(t *testing.T, bin string, env []string, input string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code, err := exitCode(cmd.Run())
	if err != nil || ctx.Err() != nil {
		t.Fatalf("CLI failed to run: %v / %v\n%s", err, ctx.Err(), stderr.String())
	}
	return stdout.String(), stderr.String(), code
}

func terminalDriver(t *testing.T, bin string, env []string, mode, config, password string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "testdata/terminal.py", bin, mode, config)
	cmd.Env = env
	// This is synthetic fixture data on a private pipe, never a user's credential.
	cmd.Stdin = strings.NewReader(password)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("terminal %s failed: %v\n%s", mode, err, out)
	}
}

func TestCLIAndTerminal(t *testing.T) {
	bin := buildCLI(t)
	dir := privateTestDir(t)
	env := testEnv(dir)
	t.Cleanup(func() { cliCommand(t, bin, env, "", "auth", "stop") })
	config := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(config, []byte("Host fixture\n HostName 127.0.0.1\n User fixture\n Port 2222\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--help"}, {"ssh", "--help"}, {"exec", "--help"}, {"doctor", "--help"}, {"session", "--help"}, {"auth", "--help"}, {"auth", "login", "--help"}, {"help", "auth", "login"}} {
		if out, stderr, code := cliCommand(t, bin, env, "", args...); code != 0 || !strings.Contains(out, "Usage:") || stderr != "" {
			t.Fatalf("help %q failed: %d %s %s", args, code, out, stderr)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("help must not start a password agent or create audit events")
	}
	for _, mode := range []string{"login", "interrupt", "terminate"} {
		terminalDriver(t, bin, env, mode, config, "terminal-fixture-secret")
	}
	out, stderr, code := cliCommand(t, bin, env, "", "auth", "status")
	if code != 0 || !strings.Contains(out, "fixture@127.0.0.1:2222") {
		t.Fatalf("missing grant: %s %s", out, stderr)
	}
	if strings.Contains(out+stderr, "terminal-fixture-secret") {
		t.Fatal("status leaked password")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "agent.sock" && e.Name() != "agent.lock" {
			t.Fatalf("unexpected credential file %s", e.Name())
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "agent.lock")); err != nil || len(b) != 0 {
		t.Fatal("agent lock file must be empty")
	}
	cliCommand(t, bin, env, "", "auth", "lock", "--all")
	cliCommand(t, bin, env, "", "auth", "lock", "--all")
	out, _, code = cliCommand(t, bin, env, "", "auth", "status")
	if code != 0 || !strings.Contains(out, "No active grants") {
		t.Fatal("lock did not remove grant")
	}
	cliCommand(t, bin, env, "", "auth", "stop")
	cliCommand(t, bin, env, "", "auth", "stop")
	terminalDriver(t, bin, env, "login", config, "terminal-fixture-secret")
	out, _, code = cliCommand(t, bin, env, "", "auth", "status")
	if code != 0 || !strings.Contains(out, "fixture@127.0.0.1:2222") {
		t.Fatal("agent could not restart after stop")
	}
	terminalDriver(t, bin, env, "default-login", config, "default-fixture-secret")
	out, _, code = cliCommand(t, bin, env, "", "auth", "status")
	if code != 0 || !strings.Contains(out, "DEFAULT (all hosts/users without an override)") || strings.Contains(out, "default-fixture-secret") {
		t.Fatal("default grant was not shown safely")
	}
	cliCommand(t, bin, env, "", "auth", "lock", "-F", config, "fixture")
	out, _, code = cliCommand(t, bin, env, "", "auth", "status")
	if code != 0 || !strings.Contains(out, "blocked (locked or expired; default disabled)") || !strings.Contains(out, "DEFAULT") {
		t.Fatal("host lock must block fallback while retaining default")
	}
	cliCommand(t, bin, env, "", "auth", "forget", "-F", config, "fixture")
	out, _, code = cliCommand(t, bin, env, "", "auth", "status")
	if code != 0 || strings.Contains(out, "fixture@127.0.0.1:2222") || !strings.Contains(out, "DEFAULT") {
		t.Fatal("forget must remove the override while retaining default")
	}
	cliCommand(t, bin, env, "", "auth", "lock", "--default")
	out, _, code = cliCommand(t, bin, env, "", "auth", "status")
	if code != 0 || !strings.Contains(out, "No active grants") {
		t.Fatal("default lock did not clear the default password")
	}
	cliCommand(t, bin, env, "", "auth", "stop")
	if _, stderr, code := cliCommand(t, bin, env, "", "auth", "lock", "-F", config, "fixture"); code != 0 {
		t.Fatalf("host exclusion could not start an agent: %s", stderr)
	}
	terminalDriver(t, bin, env, "default-login", config, "default-fixture-secret")
	out, _, code = cliCommand(t, bin, env, "", "auth", "status")
	if code != 0 || !strings.Contains(out, "default disabled") || !strings.Contains(out, "DEFAULT") {
		t.Fatal("setting a default lost a previously locked host exclusion")
	}
}
