//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDoctorResultsAuditAndReuse(t *testing.T) {
	bin, env, config, name := newSSHFixture(t)
	run := func(input string, args ...string) (string, string, int) {
		return cliCommand(t, bin, env, input, args...)
	}
	decodeDoctor := func(out string) doctorReport {
		t.Helper()
		var r doctorReport
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("doctor did not return JSON: %v %s", err, out)
		}
		return r
	}
	out, stderr, code := run("", "doctor", "-F", config, "fixture", "--json")
	r := decodeDoctor(out)
	if code == 0 || r.Ready || r.ErrorType != "authorization_missing" {
		t.Fatalf("doctor ignored missing credentials: %d %+v %s", code, r, stderr)
	}
	terminalDriver(t, bin, env, "login", config, "integration-fixture-only")
	out, stderr, code = run("", "doctor", "-F", config, "fixture", "--json")
	r = decodeDoctor(out)
	if code != 0 || !r.Ready || r.AuthorizationSource != "host" {
		t.Fatalf("doctor failed: %d %+v %s", code, r, stderr)
	}
	for _, check := range r.Checks {
		if check.Status != "pass" {
			t.Fatalf("doctor check did not pass: %+v", check)
		}
	}

	resultFile := filepath.Join(t.TempDir(), "result.json")
	out, stderr, code = run("", "exec", "--json", "--result-file", resultFile, "--task-id", "investigation-1", "-F", config, "fixture", "printf out; printf err >&2; exit 7")
	var result executionResult
	if err := json.Unmarshal([]byte(out), &result); err != nil || code != 7 || result.ExitCode != 7 || result.ErrorType != "command_failed" || result.Stdout != "out" || result.Stderr != "err" {
		t.Fatalf("invalid execution result: %v %d %s %s", err, code, out, stderr)
	}
	saved, err := os.ReadFile(resultFile)
	if err != nil || !bytes.Equal(bytes.TrimSpace(saved), bytes.TrimSpace([]byte(out))) {
		t.Fatal("result file differs from stdout JSON")
	}
	if info, _ := os.Stat(resultFile); info.Mode().Perm() != 0600 {
		t.Fatal("result file permissions are unsafe")
	}
	if _, _, code := run("", "exec", "--json", "--result-file", resultFile, "-F", config, "fixture", "exit 0"); code != 125 {
		t.Fatal("existing result files must not be overwritten")
	}

	before := strings.Count(fixtureCommand(t, "docker", "logs", name), "Accepted publickey for")
	requests := []sessionRequest{
		{ID: "one", Command: "printf one; printf diagnostic >&2"},
		{ID: "root", Command: "sudo id -u"},
		{ID: "nonzero", Command: "exit 7"},
		{ID: "timeout", Command: "sleep 10", Timeout: "200ms"},
		{ID: "after", Command: "printf after-timeout"},
		{ID: "binary", Command: "cat", StdinBase64: base64.StdEncoding.EncodeToString([]byte{0xff, 0, 1})},
		{ID: "exit255", Command: "exit 255"},
	}
	var input bytes.Buffer
	for _, q := range requests {
		json.NewEncoder(&input).Encode(q)
	}
	out, stderr, code = run(input.String(), "session", "--task-id", "investigation-2", "-F", config, "fixture")
	if code != 1 {
		t.Fatalf("session should report failed commands: %d %s %s", code, out, stderr)
	}
	var results []executionResult
	dec := json.NewDecoder(strings.NewReader(out))
	for dec.More() {
		var value executionResult
		if err := dec.Decode(&value); err != nil {
			t.Fatalf("invalid session JSONL: %v %s", err, out)
		}
		results = append(results, value)
	}
	if len(results) != len(requests) {
		t.Fatalf("missing session results: %s %s", out, stderr)
	}
	if results[0].Stdout != "one" || results[0].Stderr != "diagnostic" || results[1].Stdout != "0\n" || results[1].AuthorizationSource != "host" || results[2].ExitCode != 7 || results[3].ErrorType != "execution_timeout" || !results[3].CancellationAttempted || results[4].Stdout != "after-timeout" || results[5].StdoutBase64 != requests[5].StdinBase64 || results[6].ExitCode != 255 || results[6].ErrorType != "command_failed" {
		t.Fatalf("session behavior differs: %s %s", out, stderr)
	}
	for i, value := range results {
		if value.RequestID != requests[i].ID || value.RunID != results[0].RunID {
			t.Fatal("session correlation was lost")
		}
	}
	after := strings.Count(fixtureCommand(t, "docker", "logs", name), "Accepted publickey for")
	if after-before != 1 {
		t.Fatalf("session opened %d SSH connections, expected one", after-before)
	}
	// Keep a previous command's capability deliberately. It must not work in a
	// later command on the same live SSH connection, even with its new ID.
	saveGrant := `import json,os,stat
d=os.path.dirname(os.environ['SSH_SUDO_SOCKET'])
i=os.environ['SSH_SUDO_COMMAND_ID']
p=os.path.join(d,i+'.grant')
assert stat.S_IMODE(os.stat(p).st_mode)==0o600
q={'id':'a'*32,'command_id':i,'token':open(p).read()}
with open(os.path.join(d,'previous.json'),'w') as f: json.dump(q,f)
`
	reuseGrant := `import json,os,socket
d=os.path.dirname(os.environ['SSH_SUDO_SOCKET'])
q=json.load(open(os.path.join(d,'previous.json')))
assert not os.path.exists(os.path.join(d,q['command_id']+'.grant'))
for i in (q['command_id'],os.environ['SSH_SUDO_COMMAND_ID']):
 q['command_id']=i
 with socket.socket(socket.AF_UNIX) as s:
  s.settimeout(3)
  s.connect(os.environ['SSH_SUDO_SOCKET'])
  s.sendall(json.dumps(q).encode()+b'\n')
  r=json.loads(s.makefile('rb').readline())
  assert r.get('error_type')=='password_grant_denied' and not r.get('password')
print('old grant denied')
`
	input.Reset()
	for _, q := range []sessionRequest{
		{Command: "python3 -c " + shellQuote(saveGrant)},
		{Command: "python3 -c " + shellQuote(reuseGrant) + " && sudo id -u"},
	} {
		json.NewEncoder(&input).Encode(q)
	}
	grantOut, grantStderr, grantCode := run(input.String(), "session", "-F", config, "fixture")
	if grantCode != 0 || !strings.Contains(grantOut, `old grant denied\n0\n`) {
		t.Fatalf("command grant isolation failed: %d %s %s", grantCode, grantOut, grantStderr)
	}
	log, err := os.ReadFile(filepath.Join(results[0].AuditPath, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"integration-fixture-only", "after-timeout", "sleep 10", "diagnostic"} {
		if bytes.Contains(log, []byte(forbidden)) {
			t.Fatalf("audit leaked command/output content: %s", forbidden)
		}
	}
	for _, event := range []string{"connection.opened", "password.requested", "password.sent", "command.cancellation_requested", "command.finished", "run.finished"} {
		if !bytes.Contains(log, []byte(event)) {
			t.Fatalf("missing audit event %s", event)
		}
	}
	commandsFile := filepath.Join(t.TempDir(), "commands.jsonl")
	if err := os.WriteFile(commandsFile, []byte("{\"id\":\"file\",\"command\":\"printf file-input\"}\nnot-json\n{\"id\":\"last\",\"command\":\"printf still-running\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, stderr, code = run("", "session", "--commands", commandsFile, "-F", config, "fixture")
	if code != 1 || !strings.Contains(out, "file-input") || !strings.Contains(out, "protocol_error") || !strings.Contains(out, "still-running") {
		t.Fatalf("file/invalid-request session failed: %d %s %s", code, out, stderr)
	}
	badAudit := filepath.Join(t.TempDir(), "not-a-directory")
	os.WriteFile(badAudit, nil, 0600)
	out, _, code = run("", "exec", "--json", "--audit-dir", badAudit, "-F", config, "fixture", "touch /tmp/must-not-execute")
	if code != 125 || !strings.Contains(out, "audit_failed") {
		t.Fatal("audit failure did not reject execution")
	}
	fixtureCommand(t, "docker", "exec", name, "test", "!", "-e", "/tmp/must-not-execute")

	// ConnectTimeout also bounds ProxyCommand and authentication setup.
	start := time.Now()
	out, _, code = run("", "exec", "--json", "--connect-timeout", "200ms", "-o", "ProxyCommand=sleep 20", "-F", config, "fixture", "printf must-not-run")
	if err := json.Unmarshal([]byte(out), &result); err != nil || code != 124 || result.ErrorType != "connection_timeout" || time.Since(start) > 5*time.Second {
		t.Fatalf("connection timeout failed: %d %s", code, out)
	}
	fixtureCommand(t, "docker", "exec", name, "mv", "/usr/bin/python3", "/usr/bin/python3.saved")
	out, _, code = run("", "doctor", "-F", config, "fixture", "--json")
	r = decodeDoctor(out)
	fixtureCommand(t, "docker", "exec", name, "mv", "/usr/bin/python3.saved", "/usr/bin/python3")
	if code == 0 || r.ErrorType != "remote_requirements_missing" {
		t.Fatalf("doctor missed absent Python: %s", out)
	}
	if left := fixtureCommand(t, "docker", "exec", name, "find", "/tmp", "-maxdepth", "1", "-name", "ssh-sudo-*"); left != "" {
		t.Fatal("temporary remote helpers were left behind")
	}
}

func TestInvestigationSignalAndIdleTimeout(t *testing.T) {
	bin, env, config, name := newSSHFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "exec", "-F", config, "fixture", "printf ready; sleep 20")
	cmd.Env = env
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan bool, 1)
	go func() {
		b := make([]byte, 5)
		_, err := io.ReadFull(stdout, b)
		ready <- err == nil && string(b) == "ready"
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("remote command did not become ready")
		}
	case <-ctx.Done():
		t.Fatal("remote command timed out during setup")
	}
	cmd.Process.Signal(syscall.SIGTERM)
	code, _ := exitCode(cmd.Wait())
	if code != 130 || !strings.Contains(diagnostic.String(), "canceled") {
		t.Fatalf("signal cancellation failed: %d %s", code, diagnostic.String())
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	idle := exec.CommandContext(ctx2, bin, "session", "--session-timeout", "200ms", "-F", config, "fixture")
	idle.Env = env
	pipe, err := idle.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	var out bytes.Buffer
	idle.Stdout = &out
	if err := idle.Start(); err != nil {
		t.Fatal(err)
	}
	code, _ = exitCode(idle.Wait())
	if code != 124 || !strings.Contains(out.String(), "execution_timeout") {
		t.Fatalf("idle session did not time out: %d %s", code, out.String())
	}
	// Cancellation should remove ordinary unprivileged sleep children.
	if output := fixtureCommand(t, "docker", "exec", name, "bash", "-c", "ps -eo args | grep '^sleep 20$' || true"); output != "" {
		t.Fatal("canceled investigation left an unprivileged sleep process")
	}
	var auditRoot string
	for _, entry := range env {
		if strings.HasPrefix(entry, "SSH_SUDO_AUDIT_DIR=") {
			auditRoot = strings.TrimPrefix(entry, "SSH_SUDO_AUDIT_DIR=")
		}
	}
	beforeEntries, _ := os.ReadDir(auditRoot)
	previous := make(map[string]bool)
	for _, entry := range beforeEntries {
		previous[entry.Name()] = true
	}
	lostCtx, lostCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer lostCancel()
	lost := exec.CommandContext(lostCtx, bin, "session", "-F", config, "fixture")
	lost.Env = env
	lostInput, err := lost.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer lostInput.Close()
	var lostOutput bytes.Buffer
	lost.Stdout = &lostOutput
	if err := lost.Start(); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	readyToDisconnect := false
	for !readyToDisconnect {
		entries, _ := os.ReadDir(auditRoot)
		for _, entry := range entries {
			if previous[entry.Name()] {
				continue
			}
			data, _ := os.ReadFile(filepath.Join(auditRoot, entry.Name(), "events.jsonl"))
			if bytes.Contains(data, []byte("helpers.ready")) {
				readyToDisconnect = true
			}
		}
		if !readyToDisconnect {
			select {
			case <-ticker.C:
			case <-lostCtx.Done():
				t.Fatal("idle session never became ready")
			}
		}
	}
	killConnection := "import os,signal\nfor p in os.listdir('/proc'):\n if not p.isdigit(): continue\n try:\n  command=open('/proc/'+p+'/cmdline','rb').read()\n  if command.startswith(b'sshd: investigator'): os.kill(int(p),signal.SIGKILL)\n except (FileNotFoundError,ProcessLookupError): pass\n"
	fixtureCommand(t, "docker", "exec", name, "python3", "-c", killConnection)
	code, _ = exitCode(lost.Wait())
	if code != 255 || !strings.Contains(lostOutput.String(), "session_lost") {
		t.Fatalf("idle disconnect was not reported promptly: %d %s", code, lostOutput.String())
	}
}
