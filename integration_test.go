//go:build integration

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixtureCommand(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fixture command %s failed: %v\n%s", args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

func newSSHFixture(t *testing.T) (string, []string, string, string) {
	t.Helper()
	if os.Getenv("SSH_SUDO_E2E") != "1" {
		t.Skip("set SSH_SUDO_E2E=1 and build ssh-sudo-test:local from testdata/sshd")
	}
	bin := buildCLI(t)
	dir := privateTestDir(t)
	env := testEnv(dir)
	t.Cleanup(func() { cliCommand(t, bin, env, "", "auth", "stop") })
	keys := t.TempDir()
	key := filepath.Join(keys, "key")
	fixtureCommand(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	name := "ssh-sudo-e2e-" + fmt.Sprint(os.Getpid())
	fixtureCommand(t, "docker", "run", "--detach", "--rm", "--name", name,
		"--publish", "127.0.0.1::22", "ssh-sudo-test:local", "/usr/sbin/sshd", "-D", "-e", "-o", "LogLevel=VERBOSE")
	t.Cleanup(func() { fixtureCommand(t, "docker", "rm", "-f", name) })
	fixtureCommand(t, "docker", "cp", key+".pub", name+":/home/investigator/.ssh/authorized_keys")
	fixtureCommand(t, "docker", "exec", name, "chown", "investigator:investigator", "/home/investigator/.ssh/authorized_keys")
	address := fixtureCommand(t, "docker", "port", name, "22/tcp")
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	// Pin the exact key from the container; never bypass host-key verification.
	hostkey := fixtureCommand(t, "docker", "exec", name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub")
	knownHosts := filepath.Join(keys, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte("[127.0.0.1]:"+port+" "+hostkey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(keys, "config")
	content := fmt.Sprintf("Host fixture\n HostName 127.0.0.1\n Port %s\n User investigator\n IdentityFile %s\n IdentitiesOnly yes\n UserKnownHostsFile %s\n StrictHostKeyChecking yes\n BatchMode yes\n ConnectTimeout 3\n", port, key, knownHosts)
	if err := os.WriteFile(config, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	// Wait for SSH readiness using a bounded, observable connection attempt.
	readyCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var lastOutput string
	for {
		cmd := exec.CommandContext(readyCtx, "ssh", "-F", config, "fixture", "true")
		if out, err := cmd.CombinedOutput(); err == nil {
			break
		} else if readyCtx.Err() != nil {
			t.Fatalf("fixture SSH not ready: %s\n%s", lastOutput, fixtureCommand(t, "docker", "logs", name))
		} else {
			lastOutput = string(out)
		}
	}
	return bin, env, config, name
}

func TestRealSSHAndSudo(t *testing.T) {
	bin, env, config, name := newSSHFixture(t)
	keys := filepath.Dir(config)
	run := func(input, command string) (string, string, int) {
		return cliCommand(t, bin, env, input, "-F", config, "fixture", command)
	}
	if out, stderr, code := run("", "printf ordinary"); code != 0 || out != "ordinary" {
		t.Fatalf("normal command without credentials failed: %d %q %s", code, out, stderr)
	}
	if out, stderr, code := run("", "sudo id -u"); code == 0 || out != "" || !strings.Contains(stderr, "no password agent") {
		t.Fatalf("unauthorized sudo did not fail closed: %d %q %s", code, out, stderr)
	}
	terminalDriver(t, bin, env, "default-login", config, "integration-fixture-only")
	if out, stderr, code := run("", "sudo id -u"); code != 0 || out != "0\n" {
		t.Fatalf("default password failed: %d %q %s", code, out, stderr)
	}
	terminalDriver(t, bin, env, "login", config, "wrong-fixture-password")
	if _, stderr, code := run("", "sudo id -u"); code == 0 || !strings.Contains(stderr, "retry refused") {
		t.Fatalf("host override did not take priority: %d %s", code, stderr)
	}
	cliCommand(t, bin, env, "", "auth", "lock", "-F", config, "fixture")
	if _, stderr, code := run("", "sudo id -u"); code == 0 || !strings.Contains(stderr, "override blocks the default") {
		t.Fatalf("host lock did not exclude default: %d %s", code, stderr)
	}
	cliCommand(t, bin, env, "", "auth", "forget", "-F", config, "fixture")
	if out, stderr, code := run("", "sudo id -u"); code != 0 || out != "0\n" {
		t.Fatalf("forget did not restore default fallback: %d %q %s", code, out, stderr)
	}
	terminalDriver(t, bin, env, "login", config, "integration-fixture-only")
	interactiveCtx, interactiveCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer interactiveCancel()
	interactive := exec.CommandContext(interactiveCtx, "python3", "testdata/session.py", bin, config)
	interactive.Env = env
	if out, err := interactive.CombinedOutput(); err != nil {
		t.Fatalf("interactive SSH failed: %v\n%s", err, out)
	}

	for _, tc := range []struct {
		name, input, command, want string
		code                       int
	}{
		{"root", "", "sudo id -u", "0\n", 0},
		{"binary stdin", "payload\x00with\nnewlines\n", "sudo cat", "payload\x00with\nnewlines\n", 0},
		{"pipeline", "", "printf pipeline | sudo cat", "pipeline", 0},
		{"multiple sudo", "", "sudo id -u; sudo id -u", "0\n0\n", 0},
		{"nested bash", "", "bash -c 'sudo id -u'", "0\n", 0},
		{"quotes", "", "sudo printf '%s\\n' \"a'b\" '$HOME' '$(whoami)'", "a'b\n$HOME\n$(whoami)\n", 0},
		{"fake prompt", "", "printf '[sudo] password for investigator:'", "[sudo] password for investigator:", 0},
		{"exit status", "", "sudo sh -c 'exit 42'", "", 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, stderr, code := run(tc.input, tc.command)
			if code != tc.code || out != tc.want {
				t.Fatalf("code=%d expected=%d, stdout=%q expected=%q, stderr=%s", code, tc.code, out, tc.want, stderr)
			}
			if strings.Contains(out+stderr, "integration-fixture-only") {
				t.Fatal("password appeared in command output")
			}
		})
	}
	// Concurrent sessions have distinct sockets and request IDs.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, stderr, code := run("", "sudo id -u")
			if code != 0 || out != "0\n" {
				t.Errorf("concurrent sudo: code=%d stdout=%q stderr=%s", code, out, stderr)
			}
		}()
	}
	wg.Wait()
	terminalDriver(t, bin, env, "login", config, "wrong-fixture-password")
	if out, stderr, code := run("", "sudo id -u"); code == 0 || strings.Contains(out+stderr, "wrong-fixture-password") || !strings.Contains(stderr, "retry refused") {
		t.Fatalf("incorrect password handling failed: code=%d stdout=%q stderr=%s", code, out, stderr)
	}
	cliCommand(t, bin, env, "", "auth", "lock", "-F", config, "fixture")
	if _, stderr, code := run("", "sudo id -u"); code == 0 || !strings.Contains(stderr, "authorization missing or expired") {
		t.Fatalf("locked sudo did not fail closed: %d %s", code, stderr)
	}
	if out := fixtureCommand(t, "docker", "exec", name, "find", "/tmp", "-maxdepth", "1", "-name", "ssh-sudo-*"); out != "" {
		t.Fatal("remote helper directories were not cleaned up")
	}
	// Verify stderr stays separate from stdout across the wrapper.
	out, stderr, code := run("", "printf stdout; printf stderr >&2")
	if code != 0 || out != "stdout" || !bytes.Contains([]byte(stderr), []byte("stderr")) {
		t.Fatal("stdout/stderr routing changed")
	}
	// Reject changed host keys before any helper or password channel is created.
	badHosts := filepath.Join(keys, "bad_hosts")
	os.WriteFile(badHosts, nil, 0600)
	_, stderr, code = cliCommand(t, bin, env, "", "-o", "UserKnownHostsFile="+badHosts, "-F", config, "fixture", "sudo id -u")
	if code != 255 || !strings.Contains(stderr, "Host key verification failed") {
		t.Fatalf("host-key verification was bypassed: %d %s", code, stderr)
	}
	// Denied forwarding must fail promptly and remove the staged helper directory.
	fixtureCommand(t, "docker", "exec", name, "sed", "-i", "s/AllowStreamLocalForwarding yes/AllowStreamLocalForwarding no/", "/etc/ssh/sshd_config")
	fixtureCommand(t, "docker", "kill", "--signal=HUP", name)
	_, stderr, code = run("", "printf must-not-run")
	if code != 255 || !strings.Contains(stderr, "forwarding failed") {
		t.Fatalf("forwarding denial did not fail closed: %d %s", code, stderr)
	}
	if out := fixtureCommand(t, "docker", "exec", name, "find", "/tmp", "-maxdepth", "1", "-name", "ssh-sudo-*"); out != "" {
		t.Fatal("failed session left remote helper directories")
	}
}
