package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var errNoAgent = errors.New("no password agent; run ssh-sudo auth login in your own terminal")

const maxMessage = 32768

const (
	defaultTarget        = "*"
	agentProtocolVersion = 4
)

type request struct {
	Client   *versionInfo `json:"client,omitempty"`
	Op       string       `json:"op"`
	Target   string       `json:"target,omitempty"`
	Password []byte       `json:"password,omitempty"`
	TTL      int64        `json:"ttl,omitempty"`
}

type grantInfo struct {
	Target  string    `json:"target"`
	Expires time.Time `json:"expires"`
	Blocked bool      `json:"blocked,omitempty"`
}

type response struct {
	Agent     *agentInfo  `json:"agent,omitempty"`
	Version   int         `json:"version,omitempty"`
	Error     string      `json:"error,omitempty"`
	ErrorType string      `json:"error_type,omitempty"`
	Source    string      `json:"source,omitempty"`
	OK        bool        `json:"ok,omitempty"`
	Password  []byte      `json:"password,omitempty"`
	Expires   time.Time   `json:"expires,omitempty"`
	Grants    []grantInfo `json:"grants,omitempty"`
}

type agentInfo struct {
	versionInfo
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"started_at"`
}

type credential struct {
	password []byte
	expires  time.Time
}

type vault struct {
	mu     sync.Mutex
	grants map[string]credential
}

func newVault() *vault { return &vault{grants: make(map[string]credential)} }

func (v *vault) expire(now time.Time) {
	for key, c := range v.grants {
		if len(c.password) != 0 && !now.Before(c.expires) {
			wipe(c.password)
			// Keep only metadata: host expiry blocks fallback, and default
			// expiry remains distinguishable from a never-created grant.
			c.password = nil
			v.grants[key] = c
		}
	}
}

func (v *vault) handle(q request, now time.Time) response {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.expire(now)
	switch q.Op {
	case "ping":
		return response{}
	case "login":
		if q.Target == "" || len(q.Target) > 2048 || q.TTL <= 0 || q.TTL > int64(24*time.Hour) {
			return response{Error: "invalid grant"}
		}
		if err := validPassword(q.Password); err != nil {
			return response{Error: err.Error()}
		}
		if c, ok := v.grants[q.Target]; ok {
			wipe(c.password)
		}
		c := credential{password: bytes.Clone(q.Password), expires: now.Add(time.Duration(q.TTL))}
		v.grants[q.Target] = c
		return response{Expires: c.expires}
	case "get", "inspect":
		c, ok := v.grants[q.Target]
		source := "host"
		if !ok {
			c, ok = v.grants[defaultTarget]
			source = "default"
		}
		if ok && len(c.password) == 0 {
			kind := "authorization_blocked"
			if !c.expires.IsZero() {
				kind = "authorization_expired"
			}
			message := "sudo authorization missing or expired for this host; its override blocks the default; run auth unlock, or auth forget to use the default"
			if source == "default" {
				message = "default sudo authorization expired; run ssh-sudo auth unlock --default in your own terminal"
			}
			return response{ErrorType: kind, Source: source, Error: message}
		}
		if !ok {
			return response{ErrorType: "authorization_missing", Error: "sudo authorization missing or expired; run ssh-sudo auth unlock in your own terminal"}
		}
		r := response{Source: source, Expires: c.expires}
		if q.Op == "get" {
			r.Password = bytes.Clone(c.password)
		}
		return r
	case "lock", "forget", "stop":
		for key, c := range v.grants {
			if q.Target == "" || q.Target == key || q.Op == "stop" {
				wipe(c.password)
				delete(v.grants, key)
			}
		}
		if q.Op == "lock" && q.Target != "" && q.Target != defaultTarget {
			// Lock also excludes a host that previously used the default.
			v.grants[q.Target] = credential{}
		}
		return response{}
	case "status":
		r := response{}
		for key, c := range v.grants {
			r.Grants = append(r.Grants, grantInfo{Target: key, Expires: c.expires, Blocked: len(c.password) == 0})
		}
		sort.Slice(r.Grants, func(i, j int) bool { return r.Grants[i].Target < r.Grants[j].Target })
		return r
	default:
		return response{Error: "unsupported agent operation"}
	}
}

// Encode into an owned buffer so the serialized secret can be cleared too.
func writeJSON(w io.Writer, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer wipe(b)
	if n, err := w.Write(b); err != nil {
		return err
	} else if n != len(b) {
		return io.ErrShortWrite
	}
	_, err = w.Write([]byte{'\n'})
	return err
}

func readJSON(r io.Reader, value any) error {
	// A bounded line protocol avoids Decoder retaining a second password buffer.
	b := make([]byte, 0, maxMessage)
	defer func() { wipe(b) }()
	var one [1]byte
	for len(b) < maxMessage {
		if _, err := io.ReadFull(r, one[:]); err != nil {
			return err
		}
		if one[0] == '\n' {
			return json.Unmarshal(b, value)
		}
		b = append(b, one[0])
	}
	return errors.New("agent message too large")
}

func rpc(dir string, q request) (response, error) {
	return rpcContext(context.Background(), dir, q)
}

func rpcContext(ctx context.Context, dir string, q request) (response, error) {
	// Status and stop remain available to diagnose/replace legacy agents. All
	// other operations first check a password-free handshake before sending any
	// credentials or asking for a password.
	if q.Op == "status" || q.Op == "stop" {
		return rawRPCContext(ctx, dir, q)
	}
	r, err := rawRPCContext(ctx, dir, request{Op: "ping"})
	if err != nil {
		return response{}, err
	}
	if err := agentVersionError(r); err != nil {
		wipe(r.Password)
		return response{}, err
	}
	if q.Op == "ping" {
		wipe(r.Password)
		r.Password = nil
		return r, nil
	}
	wipe(r.Password)
	q.Client = &processVersion
	r, err = rawRPCContext(ctx, dir, q)
	if err != nil {
		return response{}, err
	}
	if err := agentVersionError(r); err != nil {
		wipe(r.Password)
		return response{}, err
	}
	return r, nil
}

func rawRPC(dir string, q request) (response, error) {
	return rawRPCContext(context.Background(), dir, q)
}

func rawRPCContext(ctx context.Context, dir string, q request) (response, error) {
	dialer := net.Dialer{Timeout: time.Second}
	c, err := dialer.DialContext(ctx, "unix", filepath.Join(dir, "agent.sock"))
	if err != nil {
		if ctx.Err() != nil {
			return response{}, ctx.Err()
		}
		return response{}, errNoAgent
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeJSON(c, q); err != nil {
		if ctx.Err() != nil {
			return response{}, ctx.Err()
		}
		return response{}, errors.New("password agent request failed")
	}
	var r response
	if err := readJSON(c, &r); err != nil {
		wipe(r.Password)
		if ctx.Err() != nil {
			return response{}, ctx.Err()
		}
		return response{}, errors.New("password agent response failed")
	}
	if r.Error != "" {
		wipe(r.Password)
		if r.ErrorType != "" {
			return response{}, &typedError{Kind: r.ErrorType, Message: r.Error, Source: r.Source}
		}
		return response{}, errors.New(r.Error)
	}
	return r, nil
}

func ensureAgent(dir string) error {
	if _, err := rpc(dir, request{Op: "ping"}); err == nil {
		return nil
	} else if !errors.Is(err, errNoAgent) {
		return err
	}
	if processVersionError != nil {
		return failure("agent_version_unavailable", "cannot determine this executable's build fingerprint")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	child := exec.Command(exe, "__agent", dir)
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := child.Start(); err != nil {
		return err
	}
	// Reap while the parent exists; the detached agent survives a short-lived CLI.
	go child.Wait()
	for i := 0; i < 100; i++ {
		if _, err := rpc(dir, request{Op: "ping"}); err == nil {
			return nil
		} else if !errors.Is(err, errNoAgent) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("could not start password agent (check runtime directory and permissions)")
}

func serveAgent(dir string) error {
	if processVersionError != nil {
		return failure("agent_version_unavailable", "cannot determine this executable's build fingerprint")
	}
	if err := checkPrivateDir(dir); err != nil {
		return err
	}
	if err := harden(); err != nil {
		return fmt.Errorf("cannot disable credential process dumps: %w", err)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil // Another agent owns the socket.
	}
	path := filepath.Join(dir, "agent.sock")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := listenPrivate(path)
	if err != nil {
		return err
	}
	defer l.Close()
	defer os.Remove(path)
	v := newVault()
	info := agentInfo{versionInfo: processVersion, PID: os.Getpid(), StartedAt: time.Now().UTC()}
	defer v.handle(request{Op: "stop"}, time.Now())
	done := make(chan struct{})
	defer close(done)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	go func() {
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case now := <-tick.C:
				v.mu.Lock()
				v.expire(now)
				v.mu.Unlock()
			case <-sigs:
				l.Close()
				return
			case <-done:
				return
			}
		}
	}()
	// Handle each bounded request serially; stop cannot race a concurrent login.
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		stop := false
		// Scope each request separately so temporary stacks can be erased before
		// the next request, rather than waiting for the daemon to terminate.
		withSecret(func() {
			var q request
			defer func() { wipe(q.Password) }()
			if err := readJSON(c, &q); err != nil {
				return
			}
			r := handleAgentRequest(v, q, info, time.Now())
			r.Version = agentProtocolVersion
			r.Agent = &info
			defer wipe(r.Password)
			writeJSON(c, r)
			stop = q.Op == "stop"
		})
		c.Close()
		if stop {
			return nil
		}
	}
}

func handleAgentRequest(v *vault, q request, info agentInfo, now time.Time) response {
	if q.Op != "ping" && q.Op != "status" && q.Op != "stop" && (q.Client == nil || !sameVersion(*q.Client, info.versionInfo)) {
		return response{ErrorType: "agent_version_mismatch", Error: "client and password agent builds differ; use the current ssh-sudo executable and run auth restart, then auth login again (restart clears all passwords and host overrides)"}
	}
	return v.handle(q, now)
}

// A stop response can arrive before deferred socket/lock cleanup completes.
// Wait for the old agent's lock rather than killing a PID or racing startup.
func restartAgent(dir string) error {
	if processVersionError != nil {
		return failure("agent_version_unavailable", "cannot determine this executable's build fingerprint")
	}
	if _, err := rawRPC(dir, request{Op: "stop"}); err != nil && !errors.Is(err, errNoAgent) {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		lock, err := os.OpenFile(filepath.Join(dir, "agent.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		lock.Close()
		if err == nil {
			return ensureAgent(dir)
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			return err
		}
		if !time.Now().Before(deadline) {
			return failure("agent_restart_timeout", "password agent did not stop within 5s; retry auth restart after active requests finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func listenPrivate(path string) (net.Listener, error) {
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
