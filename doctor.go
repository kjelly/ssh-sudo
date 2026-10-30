package main

import (
	"context"
	"time"
)

type doctorCheck struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	ErrorType string `json:"error_type,omitempty"`
	Message   string `json:"message,omitempty"`
}
type doctorReport struct {
	SchemaVersion       int           `json:"schema_version"`
	RunID               string        `json:"run_id"`
	TaskID              string        `json:"task_id,omitempty"`
	Host                string        `json:"host"`
	Target              string        `json:"target,omitempty"`
	StartedAt           time.Time     `json:"started_at"`
	FinishedAt          time.Time     `json:"finished_at"`
	Ready               bool          `json:"ready"`
	ExitCode            int           `json:"exit_code"`
	ErrorType           string        `json:"error_type,omitempty"`
	AuthorizationSource string        `json:"authorization_source,omitempty"`
	Checks              []doctorCheck `json:"checks"`
	AuditPath           string        `json:"audit_path"`
}

func doctor(parent context.Context, inv invocation, opts clientOptions, a *auditLog, c *connection, connErr error) doctorReport {
	r := doctorReport{SchemaVersion: 1, RunID: a.runID, TaskID: opts.TaskID, Host: inv.Host, Target: a.target, StartedAt: time.Now().UTC(), Ready: true, AuditPath: a.dir}
	add := func(name string, err error) {
		check := doctorCheck{Name: name, Status: "pass"}
		if err != nil {
			check.Status, check.ErrorType, check.Message = "fail", errorKind(err, "check_failed"), err.Error()
			if r.Ready {
				r.ExitCode, r.ErrorType = codeForError(check.ErrorType), check.ErrorType
			}
			r.Ready = false
		}
		r.Checks = append(r.Checks, check)
	}
	add("ssh", connErr)
	if connErr == nil {
		ctx, cancel := context.WithTimeout(parent, opts.ConnectTimeout)
		checks, err := c.requirements(ctx)
		cancel()
		if err != nil {
			add("prerequisites", err)
		} else {
			for _, name := range []string{"bash", "python3", "sudo"} {
				var err error
				if !checks[name] {
					err = failure("remote_requirements_missing", "remote "+name+" is not available")
				}
				add(name, err)
			}
		}
		if r.Ready {
			add("forwarding", c.prepare(parent))
		}
		cached, cachedErr := rpc(c.runtimeDir, request{Op: "inspect", Target: c.target})
		cacheCheck := doctorCheck{Name: "cached_authorization", Status: "pass"}
		if cachedErr != nil {
			cacheCheck.Status, cacheCheck.ErrorType, cacheCheck.Message = "warning", errorKind(cachedErr, "agent_failed"), cachedErr.Error()
		} else {
			r.AuthorizationSource = cached.Source
			cacheCheck.Message = cached.Source
		}
		r.Checks = append(r.Checks, cacheCheck)
		if r.Ready {
			id, _ := nonce()
			timeout := opts.Timeout
			if !opts.TimeoutSet {
				timeout = opts.ConnectTimeout
			}
			validation := c.execute(parent, id, "sudo -k -v", "doctor: sudo authentication validation", timeout, nil, false, false)
			var err error
			if validation.ExitCode != 0 {
				kind := validation.ErrorType
				if kind == "command_failed" {
					kind = "sudo_validation_failed"
				}
				err = failure(kind, "sudo credential validation failed; inspect the authorization status and sudo policy")
			}
			add("sudo_validation", err)
		}
	}
	seen := make(map[string]bool)
	for _, check := range r.Checks {
		seen[check.Name] = true
	}
	for _, name := range []string{"bash", "python3", "sudo", "forwarding", "cached_authorization", "sudo_validation"} {
		if !seen[name] {
			r.Checks = append(r.Checks, doctorCheck{Name: name, Status: "skipped"})
		}
	}
	r.FinishedAt = time.Now().UTC()
	statuses := make(map[string]string)
	for _, check := range r.Checks {
		statuses[check.Name] = check.Status
	}
	_ = a.event("doctor.finished", "", map[string]any{"ready": r.Ready, "error_type": r.ErrorType, "checks": statuses, "authorization_source": r.AuthorizationSource})
	return r
}
