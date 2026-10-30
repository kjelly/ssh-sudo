package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"time"
	"unicode/utf8"
)

type typedError struct {
	Kind    string
	Message string
	Source  string
}

func (e *typedError) Error() string      { return e.Message }
func failure(kind, message string) error { return &typedError{Kind: kind, Message: message} }
func errorKind(err error, fallback string) string {
	if errors.Is(err, errNoAgent) {
		return "authorization_missing"
	}
	var e *typedError
	if errors.As(err, &e) {
		return e.Kind
	}
	return fallback
}

type executionResult struct {
	SchemaVersion         int       `json:"schema_version"`
	RunID                 string    `json:"run_id"`
	TaskID                string    `json:"task_id,omitempty"`
	ID                    string    `json:"id"`
	RequestID             string    `json:"request_id,omitempty"`
	Host                  string    `json:"host"`
	Target                string    `json:"target,omitempty"`
	Command               string    `json:"command,omitempty"`
	CommandSHA256         string    `json:"command_sha256"`
	Label                 string    `json:"label,omitempty"`
	StartedAt             time.Time `json:"started_at"`
	FinishedAt            time.Time `json:"finished_at"`
	DurationMS            int64     `json:"duration_ms"`
	ExitCode              int       `json:"exit_code"`
	ErrorType             string    `json:"error_type,omitempty"`
	Error                 string    `json:"error,omitempty"`
	TimedOut              bool      `json:"timed_out"`
	Canceled              bool      `json:"canceled"`
	AuthorizationSource   string    `json:"authorization_source,omitempty"`
	Stdout                string    `json:"stdout,omitempty"`
	Stderr                string    `json:"stderr,omitempty"`
	StdoutBase64          string    `json:"stdout_base64,omitempty"`
	StderrBase64          string    `json:"stderr_base64,omitempty"`
	StdoutTruncated       bool      `json:"stdout_truncated"`
	StderrTruncated       bool      `json:"stderr_truncated"`
	CancellationAttempted bool      `json:"cancellation_attempted"`
	AuditPath             string    `json:"audit_path,omitempty"`
}

func commandDigest(command string) string {
	h := sha256.Sum256([]byte(command))
	return hex.EncodeToString(h[:])
}

const captureLimit = 1024 * 1024

type captureWriter struct {
	mu     sync.Mutex
	data   []byte
	total  int64
	mirror io.Writer
}

func (w *captureWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.total += int64(len(p))
	if left := captureLimit - len(w.data); left > 0 {
		n := len(p)
		if n > left {
			n = left
		}
		w.data = append(w.data, p[:n]...)
	}
	if w.mirror != nil {
		return w.mirror.Write(p)
	}
	return len(p), nil
}

func (w *captureWriter) fields() (text, encoded string, truncated bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if utf8.Valid(w.data) {
		text = string(w.data)
	} else {
		encoded = base64.StdEncoding.EncodeToString(w.data)
	}
	return text, encoded, w.total > int64(len(w.data))
}

func (w *captureWriter) erase() { w.mu.Lock(); defer w.mu.Unlock(); wipe(w.data); w.data = nil }
