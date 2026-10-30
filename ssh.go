package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
)

type invocation struct {
	Options []string
	Host    string
	Command []string
}

// Let OpenSSH interpret option values; only find the destination boundary.
// Options that change the connection lifetime or session type are unsupported.
func parseSSH(args []string) (invocation, error) {
	var inv invocation
	const withValue = "BbcDEeFIiJLlmPpR"
	const flags = "1246AaCgKkqTtvXxYy"
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			i++
			if i == len(args) {
				return inv, errors.New("missing SSH destination")
			}
			inv.Host, inv.Command = args[i], args[i+1:]
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			inv.Host, inv.Command = a, args[i+1:]
			break
		}
		if len(a) < 2 || a[1] == '-' {
			return inv, fmt.Errorf("unsupported SSH option %q", a)
		}
		for j := 1; j < len(a); j++ {
			ch := a[j]
			if ch == 'o' || strings.ContainsRune(withValue, rune(ch)) {
				inv.Options = append(inv.Options, "-"+a[j:])
				if j+1 == len(a) {
					i++
					if i >= len(args) {
						return inv, fmt.Errorf("SSH option -%c requires a value", ch)
					}
					inv.Options = append(inv.Options, args[i])
				}
				break
			}
			if !strings.ContainsRune(flags, rune(ch)) {
				return inv, fmt.Errorf("SSH option -%c is unsupported (session must remain in the foreground)", ch)
			}
			inv.Options = append(inv.Options, "-"+string(ch))
		}
	}
	if inv.Host == "" || strings.HasPrefix(inv.Host, "-") || strings.ContainsAny(inv.Host, "\x00\r\n") {
		return inv, errors.New("provide an SSH destination; see ssh-sudo --help")
	}
	return inv, nil
}

// Disabling connection sharing keeps the credential forwarding lifetime bound to
// this process. First-value-wins options precede caller/config options.
func baseOptions() []string {
	return []string{"-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no",
		"-o", "RemoteCommand=none", "-o", "SessionType=default", "-o", "ForkAfterAuthentication=no"}
}

func resolveTarget(inv invocation) (string, error) {
	args := append(baseOptions(), "-G")
	args = append(args, inv.Options...)
	args = append(args, "--", inv.Host)
	cmd := exec.Command("ssh", args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("cannot resolve SSH destination: %w", err)
	}
	var host, user, port string
	for _, line := range strings.Split(string(out), "\n") {
		key, value, _ := strings.Cut(line, " ")
		switch key {
		case "hostname":
			host = strings.ToLower(strings.TrimSpace(value))
		case "user":
			user = strings.TrimSpace(value)
		case "port":
			port = strings.TrimSpace(value)
		}
	}
	if host == "" || user == "" || port == "" {
		return "", errors.New("ssh -G did not return hostname, user and port")
	}
	return user + "@" + net.JoinHostPort(host, port), nil
}

func nonce() (string, error) {
	var b [8]byte
	_, err := rand.Read(b[:])
	return hex.EncodeToString(b[:]), err
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

func sshCommand(inv invocation, prefix []string, command string) *exec.Cmd {
	args := append(baseOptions(), prefix...)
	options := inv.Options
	// -t is a direct OpenSSH switch, so it overrides even an earlier -o
	// RequestTTY=no. Setup/cleanup must never allocate a terminal.
	for _, p := range prefix {
		if p == "-T" {
			options = withoutTTY(options)
			break
		}
	}
	args = append(args, options...)
	args = append(args, "--", inv.Host, command)
	return exec.Command("ssh", args...)
}

func withoutTTY(options []string) []string {
	var out []string
	for i := 0; i < len(options); i++ {
		if options[i] == "-t" || options[i] == "-T" {
			continue
		}
		out = append(out, options[i])
		// Preserve option values verbatim, even if a value happens to be '-t'.
		if len(options[i]) == 2 && strings.ContainsRune("oBbcDEeFIiJLlmPpR", rune(options[i][1])) && i+1 < len(options) {
			i++
			out = append(out, options[i])
		}
	}
	return out
}

func runSSH(inv invocation) (int, error) {
	key, err := resolveTarget(inv)
	if err != nil {
		return 255, err
	}
	dir, err := runtimeDir()
	if err != nil {
		return 255, err
	}
	n, err := nonce()
	if err != nil {
		return 255, err
	}
	remoteDir := "/tmp/ssh-sudo-" + n
	bridgePath := filepath.Join(dir, "bridge-"+n+".sock")
	l, err := listenPrivate(bridgePath)
	if err != nil {
		return 255, err
	}
	defer os.Remove(bridgePath)
	defer l.Close()
	go serveBridge(l, dir, key)

	setup := sshCommand(inv, []string{"-T", "-o", "ClearAllForwardings=yes", "-o", "RequestTTY=no"}, setupCommand(remoteDir))
	setup.Stdout, setup.Stderr = os.Stderr, os.Stderr
	// Setup never consumes the caller's stdin. SSH key authentication is preferred;
	// OpenSSH may still prompt for its own authentication using /dev/tty.
	if code, err := exitCode(setup.Run()); code != 0 {
		return code, err
	}
	// Best-effort fallback also handles a failed forwarding/session startup.
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cleanup := sshCommand(inv, []string{"-T", "-o", "RequestTTY=no", "-o", "ClearAllForwardings=yes",
			"-o", "BatchMode=yes", "-o", "ConnectTimeout=3"}, "rm -rf -- "+shellQuote(remoteDir))
		cmd := exec.CommandContext(ctx, cleanup.Path, cleanup.Args[1:]...)
		_ = cmd.Run()
	}()

	prefix := []string{"-o", "ExitOnForwardFailure=yes", "-o", "ClearAllForwardings=no",
		"-R", remoteDir + "/password.sock:" + bridgePath}
	if len(inv.Command) == 0 && !hasTTYOption(inv.Options) && term.IsTerminal(int(os.Stdin.Fd())) {
		prefix = append(prefix, "-t")
	}
	cmd := sshCommand(inv, prefix, sessionCommand(remoteDir, inv.Command))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return exitCode(runForwardSignals(cmd))
}

func hasTTYOption(options []string) bool {
	for _, o := range options {
		if o == "-T" || o == "-t" || o == "-tt" || strings.HasPrefix(strings.ToLower(o), "requesttty") {
			return true
		}
	}
	return false
}

func runForwardSignals(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	sigs := make(chan os.Signal, 4)
	done := make(chan struct{})
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	defer close(done)
	go func() {
		for {
			select {
			case s := <-sigs:
				_ = cmd.Process.Signal(s)
			case <-done:
				return
			}
		}
	}()
	return cmd.Wait()
}

type passwordRequest struct {
	ID string `json:"id"`
}

func serveBridge(l net.Listener, dir, target string) {
	var mu sync.Mutex
	used := make(map[string]bool)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			var q passwordRequest
			if err := readJSON(c, &q); err != nil || len(q.ID) != 32 {
				writeJSON(c, response{Error: "invalid askpass request"})
				return
			}
			mu.Lock()
			repeated := used[q.ID] || len(used) >= 128
			if len(used) < 128 {
				used[q.ID] = true
			}
			mu.Unlock()
			if repeated {
				writeJSON(c, response{Error: "automatic password retry refused; verify the password in your own terminal"})
				return
			}
			// Explicitly enter on this goroutine; do not depend on inheritance
			// from the goroutine that accepted the forwarding connection.
			withSecret(func() {
				r, err := rpc(dir, request{Op: "get", Target: target})
				if err != nil {
					writeJSON(c, response{Error: err.Error()})
					return
				}
				defer wipe(r.Password)
				writeJSON(c, r)
			})
		}()
	}
}
