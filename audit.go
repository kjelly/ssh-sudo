package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

type auditLog struct {
	mu            sync.Mutex
	file          *os.File
	dir           string
	runID         string
	taskID        string
	target        string
	recordCommand bool
	sequence      uint64
	err           error
}

type auditEvent struct {
	SchemaVersion int       `json:"schema_version"`
	Sequence      uint64    `json:"sequence"`
	Time          time.Time `json:"time"`
	RunID         string    `json:"run_id"`
	TaskID        string    `json:"task_id,omitempty"`
	Target        string    `json:"target,omitempty"`
	Type          string    `json:"type"`
	CommandID     string    `json:"command_id,omitempty"`
	Details       any       `json:"details,omitempty"`
}

func newAudit(opts clientOptions, host string) (*auditLog, error) {
	root := opts.AuditDir
	if root == "" {
		root = os.Getenv("SSH_SUDO_AUDIT_DIR")
	}
	if root == "" {
		state := os.Getenv("XDG_STATE_HOME")
		if !filepath.IsAbs(state) {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			state = filepath.Join(home, ".local", "state")
		}
		root = filepath.Join(state, "ssh-sudo", "audit")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	if err := checkOwnedDir(root); err != nil {
		return nil, err
	}
	id, err := nonce()
	if err != nil {
		return nil, err
	}
	id = time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + id
	dir := filepath.Join(root, id)
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	a := &auditLog{file: f, dir: dir, runID: id, taskID: opts.TaskID, recordCommand: opts.RecordCommand}
	if err := a.event("run.started", "", map[string]any{"host": host, "uid": os.Getuid(), "go_version": runtime.Version(), "runtime_secret": runtimeSecretSupported(), "label": opts.Label}); err != nil {
		f.Close()
		return nil, err
	}
	return a, nil
}

func (a *auditLog) event(kind, commandID string, details any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.sequence++
	e := auditEvent{SchemaVersion: 1, Sequence: a.sequence, Time: time.Now().UTC(), RunID: a.runID, TaskID: a.taskID, Target: a.target, Type: kind, CommandID: commandID, Details: details}
	b, err := json.Marshal(e)
	if err == nil {
		b = append(b, '\n')
		_, err = a.file.Write(b)
	}
	if err == nil {
		err = a.file.Sync()
	}
	if err != nil {
		a.err = failure("audit_failed", "cannot persist audit event")
	}
	return a.err
}

func (a *auditLog) setTarget(target string) { a.mu.Lock(); a.target = target; a.mu.Unlock() }
func (a *auditLog) failure() error          { a.mu.Lock(); defer a.mu.Unlock(); return a.err }

func (a *auditLog) recordResult(r executionResult) error {
	// Output and raw commands are excluded from persistent audit by default.
	r.Stdout, r.Stderr, r.StdoutBase64, r.StderrBase64 = "", "", "", ""
	r.Error = "" // Free-form SSH/program diagnostics may contain secrets too.
	if !a.recordCommand {
		r.Command = ""
	}
	return a.event("command.finished", r.ID, r)
}

func (a *auditLog) close(code int, kind string) error {
	err := a.event("run.finished", "", map[string]any{"exit_code": code, "error_type": kind})
	closeErr := a.file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func writeResultFile(path string, value any) error {
	if path == "" {
		return nil
	}
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("cannot create result file (existing files are never overwritten): %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func auditFailure(err error) error {
	if err == nil {
		return nil
	}
	var te *typedError
	if errors.As(err, &te) {
		return err
	}
	return failure("audit_failed", "cannot create private audit log: "+err.Error())
}
