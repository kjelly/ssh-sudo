package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/term"
)

const help = `ssh-sudo — OpenSSH with a memory-only sudo password agent

Usage:
  ssh-sudo [ssh options] destination [command [argument ...]]
  ssh-sudo auth login  [ssh options] destination [--ttl 30m]
  ssh-sudo auth unlock [ssh options] destination [--ttl 30m]
  ssh-sudo auth login  --default [--ttl 30m]
  ssh-sudo auth unlock --default [--ttl 30m]
  ssh-sudo auth status
  ssh-sudo auth lock [ssh options] destination
  ssh-sudo auth lock --default
  ssh-sudo auth lock --all
  ssh-sudo auth forget [ssh options] destination
  ssh-sudo auth forget --default
  ssh-sudo auth stop
  ssh-sudo --help

login/unlock read a hidden password from /dev/tty. Default TTL: 15m (max 24h).
Passwords are kept only in the local agent's memory. Expiry/lock destroys the
cached password; unlock then requires entering it again. No keyring is used.

--default authorizes one password for ALL hosts/users without a host override.
Host-specific credentials take priority. A locked/expired host override blocks
the default until 'auth forget destination' removes it. 'auth lock --default'
clears only the default; 'auth lock --all' clears every credential and override.

Examples (run login/unlock yourself; coding agents only run SSH commands):
  ssh-sudo auth login --default --ttl 30m
  ssh-sudo auth login user@special-host --ttl 30m
  ssh-sudo user@host 'sudo id'

Uses system ssh, SSH config, host-key verification and SSH-agent authentication.
Remote requirements: Linux/Unix, bash, python3, sudo, Unix socket forwarding.
The remote PATH wrapper handles ordinary 'sudo' calls; absolute /usr/bin/sudo,
PATH resets, login-shell startup files and nested SSH sessions bypass it.
Interactive mode uses bash --norc -i. Transfer/tunnel-only SSH modes are rejected.
The helper does not recognize MFA or distinguish sudo rootpw/targetpw policies.
lock stops password delivery, not remote sudo timestamps or running commands.

SSH_SUDO_RUNTIME_DIR: private local agent directory (must be owned by you, 0700).
Trust boundary: your local UID, the remote account, and root. Code running as
those users can access credentials. This tool does not restrict sudo commands.
`

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssh-sudo:", err)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(help)
		fmt.Printf("\nruntime/secret protection: %t (build-time feature)\n", runtimeSecretSupported())
		return 0, nil
	}
	if err := harden(); err != nil {
		return 1, fmt.Errorf("cannot disable credential process dumps: %w", err)
	}
	if args[0] == "__agent" {
		if len(args) != 2 {
			return 1, errors.New("invalid agent invocation")
		}
		return result(serveAgent(args[1]))
	}
	if args[0] == "auth" {
		return result(auth(args[1:]))
	}
	inv, err := parseSSH(args)
	if err != nil {
		return 2, err
	}
	return runSSH(inv)
}

func result(err error) (int, error) {
	if err != nil {
		return 1, err
	}
	return 0, nil
}

func exitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ee.ExitCode() < 0 {
			return 255, nil
		}
		return ee.ExitCode(), nil
	}
	return 255, err
}

func auth(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ssh-sudo auth login|unlock|status|lock|forget|stop")
	}
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	action, rest := args[0], args[1:]
	switch action {
	case "status", "stop":
		if len(rest) != 0 {
			return errors.New("unexpected auth arguments")
		}
		r, err := rpc(dir, request{Op: action})
		if errors.Is(err, errNoAgent) {
			fmt.Println("No active password agent.")
			return nil
		}
		if err != nil {
			return err
		}
		if action == "status" {
			if len(r.Grants) == 0 {
				fmt.Println("No active grants.")
			}
			for _, g := range r.Grants {
				if g.Blocked {
					fmt.Printf("%s  blocked (locked or expired; default disabled)\n", g.Target)
				} else {
					fmt.Printf("%s  expires %s\n", targetLabel(g.Target), g.Expires.Format(time.RFC3339))
				}
			}
		} else {
			fmt.Println("Password agent stopped.")
		}
		return nil
	case "lock", "forget":
		key := ""
		if len(rest) != 1 || rest[0] != "--all" {
			key, err = authTarget(rest)
			if err != nil {
				return err
			}
		}
		if action == "lock" && key != "" && key != defaultTarget {
			// Preserve this exclusion even when the default will be set later.
			if err := ensureAgent(dir); err != nil {
				return err
			}
		}
		_, err := rpc(dir, request{Op: action, Target: key})
		if err != nil && !errors.Is(err, errNoAgent) {
			return err
		}
		if action == "lock" && key != "" && key != defaultTarget {
			fmt.Println("Host locked; default password is disabled for this host.")
		} else if action == "forget" && key != "" && key != defaultTarget {
			fmt.Println("Host override removed; an active default password may now be used.")
		} else {
			fmt.Println("Password grant cleared.")
		}
		return nil
	case "login", "unlock":
		ttl, sshArgs, err := parseTTL(rest)
		if err != nil {
			return err
		}
		key, err := authTarget(sshArgs)
		if err != nil {
			return err
		}
		return login(dir, key, ttl)
	default:
		return fmt.Errorf("unknown auth action %q", action)
	}
}

func authTarget(args []string) (string, error) {
	for _, arg := range args {
		if arg == "--default" {
			if len(args) != 1 {
				return "", errors.New("--default cannot be combined with a destination or SSH options")
			}
			return defaultTarget, nil
		}
	}
	inv, err := parseSSH(args)
	if err != nil {
		return "", err
	}
	if len(inv.Command) != 0 {
		return "", errors.New("auth does not accept a remote command")
	}
	return resolveTarget(inv)
}

func targetLabel(target string) string {
	if target == defaultTarget {
		return "DEFAULT (all hosts/users without an override)"
	}
	return target
}

func login(dir, key string, ttl time.Duration) error {
	// Keep password entry separate from stdin so a pipe cannot supply a secret.
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("a controlling terminal is required; run auth login in your own terminal")
	}
	defer tty.Close()
	// Start the agent before entering secret mode, without putting process startup
	// or its long-lived wait goroutine in the credential's temporary scope.
	if err := ensureAgent(dir); err != nil {
		return err
	}
	withSecret(func() {
		err = cachePassword(tty, dir, key, ttl)
	})
	return err
}

func cachePassword(tty *os.File, dir, key string, ttl time.Duration) error {
	fmt.Fprintf(tty, "Sudo password for %s (memory only, %s): ", targetLabel(key), ttl)
	password, err := readPassword(tty)
	fmt.Fprintln(tty)
	// ReadPassword can return partial data alongside an error.
	defer wipe(password)
	if err != nil {
		return errors.New("could not read password")
	}
	if err := validPassword(password); err != nil {
		return err
	}
	r, err := rpc(dir, request{Op: "login", Target: key, Password: password, TTL: int64(ttl)})
	if err != nil {
		return err
	}
	fmt.Printf("Authorized %s until %s (password not yet validated remotely).\n", targetLabel(key), r.Expires.Format(time.RFC3339))
	return nil
}

func parseTTL(args []string) (time.Duration, []string, error) {
	ttl := 15 * time.Minute
	var out []string
	seen := false
	for i := 0; i < len(args); i++ {
		if args[i] != "--ttl" {
			out = append(out, args[i])
			continue
		}
		if seen || i+1 == len(args) {
			return 0, nil, errors.New("provide --ttl once, followed by a duration")
		}
		seen = true
		i++
		var err error
		ttl, err = time.ParseDuration(args[i])
		if err != nil || ttl <= 0 || ttl > 24*time.Hour {
			return 0, nil, errors.New("TTL must be greater than zero and at most 24h")
		}
	}
	return ttl, out, nil
}

func uidString() string { return strconv.Itoa(os.Getuid()) }

func readPassword(tty *os.File) ([]byte, error) {
	state, err := term.GetState(int(tty.Fd()))
	if err != nil {
		return nil, err
	}
	sigs := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	defer close(done)
	defer term.Restore(int(tty.Fd()), state)
	go func() {
		select {
		case sig := <-sigs:
			term.Restore(int(tty.Fd()), state)
			os.Exit(128 + int(sig.(syscall.Signal)))
		case <-done:
		}
	}()
	return term.ReadPassword(int(tty.Fd()))
}
