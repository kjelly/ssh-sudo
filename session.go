package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

type sessionRequest struct {
	ID          string `json:"id,omitempty"`
	Command     string `json:"command"`
	Timeout     string `json:"timeout,omitempty"`
	Label       string `json:"label,omitempty"`
	StdinBase64 string `json:"stdin_base64,omitempty"`
}
type sessionLine struct {
	data []byte
	err  error
}

func runSession(parent context.Context, c *connection) (int, string, error) {
	ctx, cancel := context.WithTimeout(parent, c.opts.SessionTimeout)
	defer cancel()
	enc := json.NewEncoder(os.Stdout)
	input := os.Stdin
	if c.opts.CommandsFile != "" {
		f, err := os.Open(c.opts.CommandsFile)
		if err != nil {
			_ = enc.Encode(map[string]any{"schema_version": 1, "run_id": c.audit.runID, "error_type": "invalid_arguments", "error": "cannot open commands file", "exit_code": 2})
			return 2, "invalid_arguments", nil
		}
		defer f.Close()
		input = f
	}
	lines := make(chan sessionLine)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 4096), 2*captureLimit)
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			select {
			case lines <- sessionLine{data: line}:
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil {
			select {
			case lines <- sessionLine{err: err}:
			case <-ctx.Done():
			}
		}
	}()
	failed := false
	for count := 0; ; {
		select {
		case <-c.masterDone:
			_ = input.Close()
			_ = enc.Encode(map[string]any{"schema_version": 1, "run_id": c.audit.runID, "error_type": "session_lost", "exit_code": 255, "error": "SSH master disconnected; requests were not retried", "audit_path": c.audit.dir})
			return 255, "session_lost", nil
		case <-ctx.Done():
			_ = input.Close()
			kind := "execution_timeout"
			if parent.Err() != nil {
				kind = "canceled"
			}
			_ = enc.Encode(map[string]any{"schema_version": 1, "run_id": c.audit.runID, "error_type": kind, "exit_code": codeForError(kind), "error": "investigation session stopped", "audit_path": c.audit.dir})
			return codeForError(kind), kind, nil
		case line, ok := <-lines:
			if !ok {
				if failed {
					return 1, "command_failed", nil
				}
				return 0, "", nil
			}
			if line.err != nil {
				_ = enc.Encode(map[string]any{"schema_version": 1, "run_id": c.audit.runID, "error_type": "protocol_error", "error": "cannot read JSONL requests; each line must fit within 2 MiB", "exit_code": 2})
				return 2, "protocol_error", nil
			}
			if len(strings.TrimSpace(string(line.data))) == 0 {
				continue
			}
			if count >= 10000 {
				_ = enc.Encode(map[string]any{"schema_version": 1, "run_id": c.audit.runID, "error_type": "protocol_error", "error": "session request limit reached", "exit_code": 2})
				return 2, "protocol_error", nil
			}
			count++
			var q sessionRequest
			decoder := json.NewDecoder(strings.NewReader(string(line.data)))
			decoder.DisallowUnknownFields()
			err := decoder.Decode(&q)
			var extra any
			if err == nil && decoder.Decode(&extra) != io.EOF {
				err = fmt.Errorf("one JSON object per line is required")
			}
			timeout := c.opts.Timeout
			if q.Timeout != "" {
				var e error
				timeout, e = time.ParseDuration(q.Timeout)
				if e != nil || timeout < 0 || timeout > 24*time.Hour {
					err = fmt.Errorf("invalid command timeout")
				}
			}
			stdin, e := base64.StdEncoding.DecodeString(q.StdinBase64)
			if e != nil {
				err = fmt.Errorf("stdin_base64 is invalid")
			}
			if strings.TrimSpace(q.Command) == "" || len(q.ID) > 256 || len(q.Label) > 1024 {
				err = fmt.Errorf("command is required and ID/label lengths are bounded")
			}
			if err != nil {
				_ = c.audit.event("request.rejected", "", map[string]string{"error_type": "protocol_error"})
				_ = enc.Encode(map[string]any{"schema_version": 1, "id": q.ID, "run_id": c.audit.runID, "error_type": "protocol_error", "error": "invalid JSONL request", "exit_code": 2})
				failed = true
				continue
			}
			id, err := nonce()
			if err != nil {
				return 125, "internal_error", err
			}
			if err := c.audit.event("request.accepted", id, map[string]string{"request_id": q.ID}); err != nil {
				return 125, "audit_failed", err
			}
			r := c.execute(ctx, id, q.Command, q.Label, timeout, strings.NewReader(string(stdin)), false, false)
			r.RequestID = q.ID
			if err := enc.Encode(r); err != nil {
				return 125, "output_failed", err
			}
			if r.ExitCode != 0 {
				failed = true
			}
			if r.ErrorType == "connection_failed" || r.ErrorType == "session_lost" || r.ErrorType == "audit_failed" {
				return r.ExitCode, r.ErrorType, nil
			}
		}
	}
}
