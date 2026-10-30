package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
)

func stdinTerminal() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

type connection struct {
	inv          invocation
	opts         clientOptions
	target       string
	runtimeDir   string
	remoteDir    string
	control      string
	bridge       net.Listener
	bridgeDone   chan struct{}
	monitor      *bridgeMonitor
	grant        bridgeGrant
	audit        *auditLog
	master       *exec.Cmd
	masterDone   chan struct{}
	masterErr    error
	masterOutput captureWriter
	staged       bool
	closeOnce    sync.Once
}

func openConnection(parent context.Context, inv invocation, opts clientOptions, audit *auditLog) (*connection, error) {
	c := &connection{inv: inv, opts: opts, audit: audit, masterDone: make(chan struct{})}
	ctx, cancel := context.WithTimeout(parent, opts.ConnectTimeout)
	defer cancel()
	key, err := resolveTargetBounded(ctx, inv, opts.ConnectTimeout)
	if err != nil {
		return nil, err
	}
	c.target = key
	audit.setTarget(key)
	dir, err := runtimeDir()
	if err != nil {
		return nil, err
	}
	c.runtimeDir = dir
	if _, err := rpcContext(ctx, dir, request{Op: "ping"}); err != nil && !errors.Is(err, errNoAgent) {
		if ctx.Err() != nil {
			return nil, contextFailure(ctx, "connection_timeout")
		}
		return nil, err
	}
	n, err := nonce()
	if err != nil {
		return nil, err
	}
	c.control = filepath.Join(dir, "ctl-"+n+".sock")
	c.remoteDir = "/tmp/ssh-sudo-" + n
	l, err := listenPrivate(filepath.Join(dir, "bridge-"+n+".sock"))
	if err != nil {
		return nil, err
	}
	c.bridge = l
	c.bridgeDone = make(chan struct{})
	c.monitor = &bridgeMonitor{audit: audit}
	go func() { serveBridge(l, dir, key, &c.grant, c.monitor); close(c.bridgeDone) }()
	failed := true
	defer func() {
		if failed {
			c.Close()
		}
	}()
	args := append(commonOptions(), "-M", "-N", "-S", c.control, "-o", "ControlMaster=yes", "-o", "ControlPersist=no",
		"-o", "ConnectTimeout="+secondsOption(opts.ConnectTimeout), "-o", "ConnectionAttempts=1", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
		"-o", "ExitOnForwardFailure=yes", "-o", "RequestTTY=no", "-o", "SessionType=none")
	if !opts.InteractiveAuth {
		args = append(args, "-o", "BatchMode=yes")
	}
	args = append(args, withoutTTY(inv.Options)...)
	args = append(args, "--", inv.Host)
	c.master = exec.Command("ssh", args...)
	// A multiplexing master reads terminal FDs passed by its clients. Detach its
	// controlling terminal: a background process group in the original session
	// would otherwise receive SIGTTIN when serving an interactive client.
	c.master.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	c.master.Stdout, c.master.Stderr = &c.masterOutput, &c.masterOutput
	if opts.InteractiveAuth {
		// Native ssh may read /dev/tty; no password ever passes through this tool.
		c.master.SysProcAttr = nil
		c.master.Stderr = io.MultiWriter(os.Stderr, &c.masterOutput)
	}
	c.master.WaitDelay = time.Second
	if err := c.master.Start(); err != nil {
		return nil, failure("connection_failed", err.Error())
	}
	go func() { c.masterErr = c.master.Wait(); close(c.masterDone) }()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(c.control); err == nil {
			p := c.controlRun(ctx, "check", nil)
			if p.Code == 0 {
				break
			}
		}
		select {
		case <-ctx.Done():
			return nil, contextFailure(ctx, "connection_timeout")
		case <-c.masterDone:
			text, _, _ := c.masterOutput.fields()
			return nil, failure("connection_failed", "SSH connection failed: "+strings.TrimSpace(text))
		case <-tick.C:
		}
	}
	if err := audit.event("connection.opened", "", map[string]any{"transport": "openssh_controlmaster", "connections": 1}); err != nil {
		return nil, err
	}
	failed = false
	return c, nil
}

// A slave must never fall back to creating a different connection. ProxyCommand
// false makes OpenSSH fail closed if the private master socket disappears.
func (c *connection) slaveCommand(command string, tty bool) *exec.Cmd {
	args := append(commonOptions(), "-S", c.control, "-o", "ControlMaster=no", "-o", "ControlPersist=no",
		"-o", "ProxyCommand=false", "-o", "ProxyJump=none", "-o", "BatchMode=yes", "-o", "SessionType=default", "-o", "ClearAllForwardings=yes")
	if !tty {
		args = append(args, "-T", "-o", "RequestTTY=no")
	}
	args = append(args, filterSSHOptions(c.inv.Options, true, !tty)...)
	if tty && !hasTTYOption(c.inv.Options) {
		args = append(args, "-t")
	}
	args = append(args, "--", c.inv.Host, command)
	return exec.Command("ssh", args...)
}

func (c *connection) controlRun(ctx context.Context, op string, extra []string) processResult {
	args := []string{"-S", c.control, "-o", "ProxyCommand=false", "-o", "ProxyJump=none", "-o", "BatchMode=yes", "-o", "ControlMaster=no", "-O", op}
	args = append(args, extra...)
	args = append(args, "--", c.inv.Host)
	var out captureWriter
	defer out.erase()
	return runManaged(ctx, exec.Command("ssh", args...), nil, &out, &out, false)
}

func (c *connection) alive() bool {
	select {
	case <-c.masterDone:
		return false
	default:
		return c.master != nil && c.master.Process != nil
	}
}

func (c *connection) raw(ctx context.Context, command string) (string, string, processResult) {
	var out, diag captureWriter
	defer out.erase()
	defer diag.erase()
	p := runManaged(ctx, c.slaveCommand(command, false), nil, &out, &diag, false)
	o, _, _ := out.fields()
	d, _, _ := diag.fields()
	return o, d, p
}

var requirementCommand = `printf '{"bash":'; if command -v bash >/dev/null 2>&1; then printf true; else printf false; fi; printf ',"python3":'; if command -v python3 >/dev/null 2>&1; then printf true; else printf false; fi; printf ',"sudo":'; if command -v sudo >/dev/null 2>&1; then printf true; else printf false; fi; printf '}\n'`

func (c *connection) requirements(ctx context.Context) (map[string]bool, error) {
	out, _, p := c.raw(ctx, requirementCommand)
	if ctx.Err() != nil {
		return nil, contextFailure(ctx, "connection_timeout")
	}
	if p.Code != 0 {
		return nil, failure("connection_failed", "remote prerequisite query failed")
	}
	var checks map[string]bool
	if err := json.Unmarshal([]byte(out), &checks); err != nil {
		return nil, failure("protocol_error", "remote startup output interfered with prerequisite JSON")
	}
	return checks, nil
}

func (c *connection) prepare(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, c.opts.ConnectTimeout)
	defer cancel()
	checks, err := c.requirements(ctx)
	if err != nil {
		return err
	}
	for _, name := range []string{"bash", "python3", "sudo"} {
		if !checks[name] {
			return failure("remote_requirements_missing", "remote "+name+" is required")
		}
	}
	_, diag, p := c.raw(ctx, setupCommand(c.remoteDir))
	if ctx.Err() != nil {
		return contextFailure(ctx, "connection_timeout")
	}
	if p.Code != 0 {
		return failure("setup_failed", "remote helper setup failed: "+strings.TrimSpace(diag))
	}
	c.staged = true
	bridgePath := c.bridge.Addr().String()
	p = c.controlRun(ctx, "forward", []string{"-o", "ExitOnForwardFailure=yes", "-R", c.remoteDir + "/password.sock:" + bridgePath})
	if ctx.Err() != nil {
		return contextFailure(ctx, "connection_timeout")
	}
	if p.Code != 0 {
		return failure("forwarding_failed", "SSH Unix socket forwarding failed")
	}
	probe := `import json,socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1]); s.sendall(b'{"op":"probe"}\n'); r=json.loads(s.makefile('rb').readline(1024)); sys.exit(0 if r.get('ok') else 1)`
	_, _, p = c.raw(ctx, "python3 -c "+shellQuote(probe)+" "+shellQuote(c.remoteDir+"/password.sock"))
	if ctx.Err() != nil {
		return contextFailure(ctx, "connection_timeout")
	}
	if p.Code != 0 {
		return failure("forwarding_failed", "forwarded password channel did not pass its end-to-end probe")
	}
	return c.audit.event("helpers.ready", "", map[string]bool{"forwarding_verified": true})
}

func (c *connection) cancelRemote(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, p := c.raw(ctx, "python3 "+shellQuote(c.remoteDir+"/cancel")+" "+shellQuote(id))
	c.audit.event("command.cancellation_requested", id, map[string]any{"helper_exit_code": p.Code, "privileged_processes_may_remain": true})
}

func (c *connection) Close() {
	c.closeOnce.Do(func() {
		c.grant.revoke()
		if c.master != nil && c.master.Process != nil {
			if c.alive() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				if c.staged {
					_, _, _ = c.raw(ctx, "rm -rf -- "+shellQuote(c.remoteDir))
				}
				_ = c.controlRun(ctx, "exit", nil)
				cancel()
			}
			select {
			case <-c.masterDone:
			default:
				if c.master.SysProcAttr != nil {
					_ = syscall.Kill(-c.master.Process.Pid, syscall.SIGKILL)
				} else {
					_ = c.master.Process.Kill()
				}
				<-c.masterDone
			}
		}
		if c.bridge != nil {
			path := c.bridge.Addr().String()
			c.bridge.Close()
			<-c.bridgeDone
			_ = os.Remove(path)
		}
		if c.control != "" {
			_ = os.Remove(c.control)
		}
		c.masterOutput.erase()
		if c.audit != nil {
			_ = c.audit.event("connection.closed", "", nil)
		}
	})
}

func (c *connection) execute(parent context.Context, id, command, label string, timeout time.Duration, input io.Reader, stream, interactive bool) executionResult {
	start := time.Now()
	r := executionResult{SchemaVersion: 1, RunID: c.audit.runID, TaskID: c.opts.TaskID, ID: id, Host: c.inv.Host, Target: c.target, Command: command, CommandSHA256: commandDigest(command), Label: label, StartedAt: start.UTC(), AuditPath: c.audit.dir}
	finish := func() executionResult {
		r.FinishedAt = time.Now().UTC()
		r.DurationMS = time.Since(start).Milliseconds()
		if err := c.audit.recordResult(r); err != nil {
			r.ExitCode, r.ErrorType, r.Error = 125, "audit_failed", err.Error()
		}
		return r
	}
	if !c.alive() {
		r.ExitCode, r.ErrorType, r.Error = 255, "session_lost", "SSH master is no longer available; command was not retried"
		return finish()
	}
	if err := c.audit.event("command.started", id, map[string]string{"command_sha256": r.CommandSHA256, "label": label}); err != nil {
		r.ExitCode, r.ErrorType, r.Error = 125, "audit_failed", err.Error()
		return finish()
	}
	c.monitor.begin(id)
	ctx := parent
	cancel := func() {}
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(parent, timeout)
	}
	defer cancel()
	token, err := c.grant.begin(ctx, id)
	if err != nil {
		r.ExitCode, r.ErrorType, r.Error = 125, "internal_error", "could not create command password grant"
		return finish()
	}
	// Deliver the capability over a separate SSH stdin channel: never put it in
	// argv, command text, or SSH verbose diagnostics. It contains no sudo password.
	grantPath := c.remoteDir + "/" + id + ".grant"
	defer func() {
		c.grant.revoke()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cleanupCancel()
		_, _, _ = c.raw(cleanupCtx, "rm -f -- "+shellQuote(grantPath))
	}()
	stageCtx, stageCancel := context.WithTimeout(ctx, c.opts.ConnectTimeout)
	stage := `import os,sys; fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); f=os.fdopen(fd,'wb'); f.write(sys.stdin.buffer.read(64)); f.close()`
	var stageOut, stageDiag captureWriter
	p := runManaged(stageCtx, c.slaveCommand("python3 -c "+shellQuote(stage)+" "+shellQuote(grantPath), false), strings.NewReader(token), &stageOut, &stageDiag, false)
	stageCancel()
	stageOut.erase()
	stageDiag.erase()
	if p.Code != 0 {
		c.grant.revoke()
		r.ExitCode, r.ErrorType, r.Error = 125, "password_grant_failed", "could not stage command password grant"
		if ctx.Err() != nil {
			r.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
			r.Canceled = !r.TimedOut
			if r.TimedOut {
				r.ExitCode, r.ErrorType, r.Error = 124, "execution_timeout", "remote command exceeded its execution timeout"
			} else {
				r.ExitCode, r.ErrorType, r.Error = 130, "canceled", "remote command was canceled"
			}
		}
		return finish()
	}
	var out, diag captureWriter
	defer out.erase()
	defer diag.erase()
	if stream {
		out.mirror, diag.mirror = os.Stdout, os.Stderr
	}
	remote := wrappedCommand(c.remoteDir, id, command, interactive)
	p = runManaged(ctx, c.slaveCommand(remote, interactive), input, &out, &diag, interactive)
	c.grant.revoke()
	r.ExitCode = p.Code
	r.Stdout, r.StdoutBase64, r.StdoutTruncated = out.fields()
	r.Stderr, r.StderrBase64, r.StderrTruncated = diag.fields()
	kind, source := c.monitor.outcome()
	r.AuthorizationSource = source
	if ctx.Err() != nil {
		r.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		r.Canceled = !r.TimedOut
		if r.TimedOut {
			r.ExitCode, r.ErrorType, r.Error = 124, "execution_timeout", "remote command exceeded its execution timeout"
		} else {
			r.ExitCode, r.ErrorType, r.Error = 130, "canceled", "remote command was canceled"
		}
		if !interactive {
			r.CancellationAttempted = true
			c.cancelRemote(id)
		}
	} else if p.Code != 0 {
		r.ErrorType, r.Error = "command_failed", "remote command exited with a nonzero status"
		if p.Code == 255 {
			confirmed := false
			if !interactive && c.alive() {
				checkCtx, checkCancel := context.WithTimeout(context.Background(), 2*time.Second)
				out, _, status := c.raw(checkCtx, "cat "+shellQuote(c.remoteDir+"/"+id+".exit"))
				checkCancel()
				code, err := strconv.Atoi(strings.TrimSpace(out))
				confirmed = status.Code == 0 && err == nil && code == 255
			}
			if !confirmed {
				r.ErrorType, r.Error = "connection_failed", "SSH channel failed; command was not retried"
			}
		}
		if kind != "" {
			r.ErrorType, r.Error = kind, "sudo password delivery was denied"
		}
		if p.Err != nil {
			r.ErrorType, r.Error = "connection_failed", p.Err.Error()
		}
	}
	return finish()
}
