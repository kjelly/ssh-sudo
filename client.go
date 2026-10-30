package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func runClientMode(mode string, args []string) (int, error) {
	opts, inv, err := parseClientOptions(args, mode == "doctor" || mode == "session")
	if err == nil && mode != "session" && opts.CommandsFile != "" {
		err = errors.New("--commands is only supported by session")
	}
	if err == nil && mode == "session" && opts.ResultFile != "" {
		err = errors.New("session writes one JSON result per command to stdout; --result-file is for doctor/exec")
	}
	if err == nil && mode != "doctor" && mode != "session" && opts.JSON && len(inv.Command) == 0 {
		err = errors.New("--json requires a remote command; use session for JSONL requests")
	}
	if err == nil && mode == "exec" && len(inv.Command) == 0 {
		err = errors.New("exec requires a remote command")
	}
	if err != nil {
		if opts.JSON || mode == "session" {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "exit_code": 2, "error_type": "invalid_arguments", "error": err.Error()})
			return 2, nil
		}
		return 2, err
	}
	if mode == "session" {
		opts.JSON = true
		if opts.InteractiveAuth {
			return 2, failure("invalid_arguments", "session cannot use interactive SSH authentication")
		}
	}
	var resultFile *os.File
	if opts.ResultFile != "" {
		resultFile, err = os.OpenFile(opts.ResultFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return emitClientFailure(opts, inv.Host, "result_file_failed", "cannot create result file; existing files are never overwritten", 125)
		}
		defer resultFile.Close()
	}
	a, err := newAudit(opts, inv.Host)
	if err != nil {
		return emitClientFailure(opts, inv.Host, "audit_failed", auditFailure(err).Error(), 125)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	c, connErr := openConnection(ctx, inv, opts, a)
	finish := func(code int, kind string) error {
		if c != nil {
			c.Close()
		}
		return a.close(code, kind)
	}
	if mode == "doctor" {
		report := doctor(ctx, inv, opts, a, c, connErr)
		if err := finish(report.ExitCode, report.ErrorType); err != nil {
			report.Ready, report.ExitCode, report.ErrorType = false, 125, "audit_failed"
		}
		if err := persistResult(resultFile, report); err != nil {
			return 125, err
		}
		if opts.JSON {
			_ = json.NewEncoder(os.Stdout).Encode(report)
		} else {
			printDoctor(report)
		}
		return report.ExitCode, nil
	}
	if mode == "session" {
		if connErr == nil {
			connErr = c.prepare(ctx)
		}
		if connErr != nil {
			kind := errorKind(connErr, "connection_failed")
			code := codeForError(kind)
			_ = finish(code, kind)
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "run_id": a.runID, "task_id": opts.TaskID, "host": inv.Host, "error_type": kind, "error": connErr.Error(), "exit_code": code, "audit_path": a.dir})
			return code, nil
		}
		code, kind, sessionErr := runSession(ctx, c)
		if err := finish(code, kind); err != nil {
			return 125, err
		}
		return code, sessionErr
	}
	started := time.Now()
	id, nonceErr := nonce()
	if connErr == nil {
		connErr = nonceErr
	}
	if connErr == nil {
		connErr = c.prepare(ctx)
	}
	command := strings.Join(inv.Command, " ")
	r := executionResult{SchemaVersion: 1, RunID: a.runID, TaskID: opts.TaskID, ID: id, Host: inv.Host, Target: a.target, Command: command, CommandSHA256: commandDigest(command), Label: opts.Label, StartedAt: started.UTC(), AuditPath: a.dir}
	if connErr != nil {
		r.ErrorType, r.Error = errorKind(connErr, "connection_failed"), connErr.Error()
		r.ExitCode = codeForError(r.ErrorType)
		r.FinishedAt = time.Now().UTC()
		r.DurationMS = time.Since(started).Milliseconds()
		r.TimedOut = r.ErrorType == "connection_timeout"
		r.Canceled = r.ErrorType == "canceled"
		_ = a.recordResult(r)
	} else {
		timeout := opts.Timeout
		if len(inv.Command) == 0 && !opts.TimeoutSet {
			timeout = 0
		}
		tty := !opts.JSON && (requestedTTY(inv.Options) || (len(inv.Command) == 0 && !hasTTYOption(inv.Options) && stdinTerminal()))
		r = c.execute(ctx, id, command, opts.Label, timeout, os.Stdin, !opts.JSON, tty)
	}
	if err := finish(r.ExitCode, r.ErrorType); err != nil {
		r.ExitCode, r.ErrorType, r.Error = 125, "audit_failed", "audit finalization failed"
	}
	if err := persistResult(resultFile, r); err != nil {
		return 125, err
	}
	if opts.JSON {
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return r.ExitCode, nil
	}
	if r.ErrorType != "" && r.ErrorType != "command_failed" {
		return r.ExitCode, failure(r.ErrorType, r.Error)
	}
	return r.ExitCode, nil
}

func persistResult(file *os.File, value any) error {
	if file == nil {
		return nil
	}
	if err := json.NewEncoder(file).Encode(value); err != nil {
		return err
	}
	return file.Sync()
}

func emitClientFailure(opts clientOptions, host, kind, message string, code int) (int, error) {
	if opts.JSON {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "host": host, "exit_code": code, "error_type": kind, "error": message})
		return code, nil
	}
	return code, failure(kind, message)
}

func codeForError(kind string) int {
	switch kind {
	case "connection_timeout", "execution_timeout":
		return 124
	case "canceled":
		return 130
	case "audit_failed", "result_file_failed":
		return 125
	case "invalid_arguments", "protocol_error":
		return 2
	default:
		return 255
	}
}

func requestedTTY(options []string) bool {
	tty := false
	for _, o := range options {
		if o == "-t" {
			tty = true
		}
		if o == "-T" {
			tty = false
		}
	}
	return tty
}

func printDoctor(r doctorReport) {
	fmt.Printf("Host: %s\nTarget: %s\nReady: %t\n", r.Host, r.Target, r.Ready)
	for _, check := range r.Checks {
		fmt.Printf("%-24s %-8s %s\n", check.Name, check.Status, check.Message)
	}
	fmt.Printf("Audit: %s\n", r.AuditPath)
}
