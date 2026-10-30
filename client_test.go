package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientOptionsRespectRemoteCommand(t *testing.T) {
	opts, inv, err := parseClientOptions([]string{"--json", "--timeout=2s", "-p", "2222", "host", "printf", "--timeout", "literal"}, false)
	if err != nil || !opts.JSON || opts.Timeout != 2*time.Second || strings.Join(inv.Command, " ") != "printf --timeout literal" {
		t.Fatalf("client parser changed remote command: %v", err)
	}
	opts, inv, err = parseClientOptions([]string{"-F", "config", "host", "--json", "--connect-timeout", "500ms"}, true)
	if err != nil || !opts.JSON || inv.Host != "host" || opts.ConnectTimeout != 500*time.Millisecond {
		t.Fatal("doctor options after host were not parsed")
	}
	for _, args := range [][]string{{"--timeout", "-1s", "host"}, {"--connect-timeout", "0", "host"}, {"--timeout", "25h", "host"}, {"--json=invalid", "host"}, {"--interactive-auth", "--json", "host"}, {"--bogus", "host"}} {
		if _, _, err := parseClientOptions(args, false); err == nil {
			t.Fatalf("accepted invalid options %q", args)
		}
	}
	for _, value := range []string{"true", "false"} {
		opts, _, err := parseClientOptions([]string{"--json=" + value, "host", "true"}, false)
		if err != nil || opts.JSON != (value == "true") {
			t.Fatalf("boolean value %s: %+v %v", value, opts, err)
		}
	}
}

func TestCaptureIsBoundedAndBinarySafe(t *testing.T) {
	var out captureWriter
	data := bytes.Repeat([]byte{0xff}, captureLimit+10)
	if n, err := out.Write(data); err != nil || n != len(data) {
		t.Fatal("capture write failed")
	}
	text, binary, truncated := out.fields()
	if text != "" || binary == "" || !truncated || len(out.data) != captureLimit {
		t.Fatal("capture must preserve binary bytes and bound memory")
	}
	out.erase()
}

func TestAuditOmitsCommandOutputAndDiagnostics(t *testing.T) {
	opts := defaultClientOptions()
	opts.AuditDir = filepath.Join(privateTestDir(t), "audit")
	opts.TaskID = "case-1"
	a, err := newAudit(opts, "host")
	if err != nil {
		t.Fatal(err)
	}
	a.setTarget("user@host:22")
	if err := a.recordResult(executionResult{ID: "command", Command: "fixture-command-secret", CommandSHA256: commandDigest("fixture-command-secret"), Stdout: "fixture-output-secret", Stderr: "fixture-stderr-secret", Error: "fixture-error-secret"}); err != nil {
		t.Fatal(err)
	}
	if err := a.close(0, ""); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(a.dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"fixture-command-secret", "fixture-output-secret", "fixture-stderr-secret", "fixture-error-secret"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("audit persisted sensitive content")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	for seq := uint64(1); seq <= 3; seq++ {
		var event auditEvent
		if err := dec.Decode(&event); err != nil || event.Sequence != seq || event.RunID != a.runID || event.TaskID != "case-1" {
			t.Fatal("audit ordering or correlation is invalid")
		}
	}
	if info, _ := os.Stat(a.dir); info.Mode().Perm() != 0700 {
		t.Fatal("audit directory is not private")
	}
	if info, _ := os.Stat(filepath.Join(a.dir, "events.jsonl")); info.Mode().Perm() != 0600 {
		t.Fatal("audit file is not private")
	}
}

func TestAuditOptInAndFailure(t *testing.T) {
	opts := defaultClientOptions()
	opts.AuditDir = filepath.Join(privateTestDir(t), "audit")
	opts.RecordCommand = true
	a, err := newAudit(opts, "host")
	if err != nil {
		t.Fatal(err)
	}
	a.recordResult(executionResult{ID: "x", Command: "printf example"})
	a.close(0, "")
	b, _ := os.ReadFile(filepath.Join(a.dir, "events.jsonl"))
	if !bytes.Contains(b, []byte("printf example")) {
		t.Fatal("explicit command recording was ignored")
	}
	bad := filepath.Join(t.TempDir(), "not-a-directory")
	os.WriteFile(bad, nil, 0600)
	opts.AuditDir = bad
	if _, err := newAudit(opts, "host"); err == nil {
		t.Fatal("audit failure must block execution")
	}
}

func TestManagedProcessDeadlineAndExitStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	p := runManaged(ctx, exec.Command("sh", "-c", "sleep 20 & wait"), nil, nil, nil, false)
	if p.Code != 124 || ctx.Err() == nil || time.Since(start) > 4*time.Second {
		t.Fatal("process group timeout was not bounded")
	}
	p = runManaged(context.Background(), exec.Command("sh", "-c", "exit 42"), nil, nil, nil, false)
	if p.Code != 42 {
		t.Fatal("child exit code was not preserved")
	}
}

func TestMuxSlaveFailsClosed(t *testing.T) {
	c := &connection{control: "/tmp/private-control", inv: invocation{Host: "host", Options: []string{"-Jjump", "-p", "2222", "-t"}}}
	cmd := c.slaveCommand("printf example", false)
	args := strings.Join(cmd.Args, " ")
	if !strings.Contains(args, "ProxyCommand=false") || !strings.Contains(args, "ProxyJump=none") || strings.Contains(args, "-Jjump") || strings.Contains(args, " -t ") {
		t.Fatal("slave may reconnect or allocate an unexpected terminal")
	}
}
