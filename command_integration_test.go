//go:build integration

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestRealSSHCommandNameHosts(t *testing.T) {
	bin, env, config, _ := newSSHFixture(t)
	content, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	content = []byte(strings.Replace(string(content), "Host fixture\n", "Host fixture doctor exec session auth ssh help __agent\n", 1))
	if err := os.WriteFile(config, content, 0600); err != nil {
		t.Fatal(err)
	}
	terminalDriver(t, bin, env, "login", config, "integration-fixture-only")
	for _, host := range []string{"doctor", "exec", "session", "auth", "ssh", "help", "__agent"} {
		t.Run(host, func(t *testing.T) {
			for _, prefix := range [][]string{{"ssh", "-F", config}, {"-F", config, "--"}, {"exec", "--json", "-F", config, "--"}} {
				args := append(append([]string{}, prefix...), host, "sudo id -u; printf '%s\\n'", "--help", "--json", "-n", "doctor", "auth")
				out, stderr, code := cliCommand(t, bin, env, "", args...)
				if prefix[0] == "exec" {
					var result executionResult
					if err := json.Unmarshal([]byte(out), &result); err != nil || result.Host != host || result.ExitCode != 0 {
						t.Fatalf("structured result: %v\n%s", err, out)
					}
					out = result.Stdout
				}
				if code != 0 || out != "0\n--help\n--json\n-n\ndoctor\nauth\n" {
					t.Fatalf("%q: code=%d stdout=%q stderr=%s", args, code, out, stderr)
				}
			}
		})
	}
	// A leading doctor still chooses diagnostics; its destination can also be doctor.
	out, stderr, code := cliCommand(t, bin, env, "", "doctor", "--json", "-F", config, "--", "doctor")
	var report doctorReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || code != 0 || !report.Ready {
		t.Fatalf("doctor host doctor: %v, code=%d %s %s", err, code, out, stderr)
	}
	// Auth resolves the same canonical account for an alias named after a command.
	if out, stderr, code := cliCommand(t, bin, env, "", "auth", "lock", "-F", config, "--", "doctor"); code != 0 {
		t.Fatalf("auth alias lock: %d %s %s", code, out, stderr)
	}
	out, stderr, code = cliCommand(t, bin, env, "", "exec", "--json", "-F", config, "doctor", "sudo id -u")
	var result executionResult
	if err := json.Unmarshal([]byte(out), &result); err != nil || code == 0 || result.ErrorType != "authorization_blocked" {
		t.Fatalf("auth alias did not lock canonical grant: %v, %d %s %s", err, code, out, stderr)
	}
}
