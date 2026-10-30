package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"time"
)

type passwordRequest struct {
	ID        string `json:"id"`
	Op        string `json:"op,omitempty"`
	CommandID string `json:"command_id,omitempty"`
	Token     string `json:"token,omitempty"`
}

const maxPasswordWindow = 15 * time.Minute

// Each bridge belongs to one SSH connection/target. Only its current command
// may request passwords. Revocation cancels pending RPCs before waiting for mu;
// cancellation and expiry are also checked immediately before delivery.
type bridgeGrant struct {
	lifecycle sync.Mutex
	cancel    context.CancelFunc
	mu        sync.Mutex
	id        string
	token     string
	ctx       context.Context
	expires   time.Time
	used      map[string]bool
}

func (g *bridgeGrant) begin(ctx context.Context, id string) (string, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	g.lifecycle.Lock()
	defer g.lifecycle.Unlock()
	if g.cancel != nil {
		g.cancel()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ctx, g.cancel = context.WithCancel(ctx)
	g.id, g.token = id, hex.EncodeToString(secret[:])
	g.expires = time.Now().Add(maxPasswordWindow)
	g.used = make(map[string]bool)
	return g.token, nil
}

func (g *bridgeGrant) revoke() {
	g.lifecycle.Lock()
	defer g.lifecycle.Unlock()
	if g.cancel != nil {
		g.cancel()
		g.cancel = nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.id, g.token, g.ctx, g.used = "", "", nil, nil
}

func (g *bridgeGrant) valid(q passwordRequest) bool {
	return g.ctx != nil && g.ctx.Err() == nil && time.Now().Before(g.expires) &&
		g.id == q.CommandID && len(g.token) == 64 &&
		subtle.ConstantTimeCompare([]byte(g.token), []byte(q.Token)) == 1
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
func serveBridge(l net.Listener, dir, target string, grant *bridgeGrant, monitors ...*bridgeMonitor) {
	var monitor *bridgeMonitor
	if len(monitors) != 0 {
		monitor = monitors[0]
	}
	var workers sync.WaitGroup
	defer workers.Wait()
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
			grant.mu.Lock()
			defer grant.mu.Unlock()
			if !grant.valid(q) {
				writeJSON(c, response{Error: "command password grant is missing, invalid or expired", ErrorType: "password_grant_denied"})
				return
			}
			if err := monitor.event("password.requested", "", ""); err != nil {
				writeJSON(c, response{Error: err.Error(), ErrorType: "audit_failed"})
				return
			}
			repeated := grant.used[q.ID] || len(grant.used) >= 4096
			if len(grant.used) < 4096 {
				grant.used[q.ID] = true
			}
			if repeated {
				monitor.event("password.denied", "password_retry_refused", "")
				writeJSON(c, response{Error: "automatic password retry refused; verify the password in your own terminal", ErrorType: "password_retry_refused"})
				return
			}
			withSecret(func() {
				ctx, cancel := context.WithDeadline(grant.ctx, grant.expires)
				defer cancel()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				r, err := rpcContext(ctx, dir, request{Op: "get", Target: target})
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
				if !grant.valid(q) {
					writeJSON(c, response{Error: "command password grant expired", ErrorType: "password_grant_denied"})
					return
				}
				if err := writeJSON(c, r); err == nil {
					monitor.event("password.sent", "", r.Source)
				}
			})
		}()
	}
}
