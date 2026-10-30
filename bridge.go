package main

import (
	"errors"
	"net"
	"sync"
	"time"
)

type passwordRequest struct {
	ID        string `json:"id"`
	Op        string `json:"op,omitempty"`
	CommandID string `json:"command_id,omitempty"`
}
type bridgeMonitor struct {
	mu     sync.Mutex
	audit  *auditLog
	active string
	kind   string
	source string
}

func (m *bridgeMonitor) begin(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active, m.kind, m.source = id, "", ""
}
func (m *bridgeMonitor) outcome() (string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.kind, m.source
}
func (m *bridgeMonitor) event(kind, errorType, source string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if errorType != "" {
		m.kind = errorType
	}
	if source != "" {
		m.source = source
	}
	if m.audit == nil {
		return nil
	}
	return m.audit.event(kind, m.active, map[string]string{"error_type": errorType, "authorization_source": source})
}
func serveBridge(l net.Listener, dir, target string, monitors ...*bridgeMonitor) {
	var monitor *bridgeMonitor
	if len(monitors) != 0 {
		monitor = monitors[0]
	}
	var mu sync.Mutex
	var workers sync.WaitGroup
	defer workers.Wait()
	used := make(map[string]bool)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			var q passwordRequest
			if err := readJSON(c, &q); err != nil {
				return
			}
			if q.Op == "probe" {
				writeJSON(c, response{OK: true})
				return
			}
			if len(q.ID) != 32 {
				writeJSON(c, response{Error: "invalid askpass request"})
				return
			}
			if err := monitor.event("password.requested", "", ""); err != nil {
				writeJSON(c, response{Error: err.Error(), ErrorType: "audit_failed"})
				return
			}
			mu.Lock()
			repeated := used[q.ID] || len(used) >= 4096
			if len(used) < 4096 {
				used[q.ID] = true
			}
			mu.Unlock()
			if repeated {
				monitor.event("password.denied", "password_retry_refused", "")
				writeJSON(c, response{Error: "automatic password retry refused; verify the password in your own terminal", ErrorType: "password_retry_refused"})
				return
			}
			withSecret(func() {
				r, err := rpc(dir, request{Op: "get", Target: target})
				if err != nil {
					kind := errorKind(err, "agent_failed")
					source := ""
					var typed *typedError
					if errors.As(err, &typed) {
						source = typed.Source
					}
					monitor.event("password.denied", kind, source)
					writeJSON(c, response{Error: err.Error(), ErrorType: kind})
					return
				}
				defer wipe(r.Password)
				if err := monitor.event("password.delivery_started", "", r.Source); err != nil {
					writeJSON(c, response{Error: err.Error(), ErrorType: "audit_failed"})
					return
				}
				if err := writeJSON(c, r); err == nil {
					monitor.event("password.sent", "", r.Source)
				}
			})
		}()
	}
}
