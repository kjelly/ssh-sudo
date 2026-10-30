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

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssh-sudo:", err)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	code := 0
	root := newRootCommand(func(mode string, args []string) (err error) {
		switch mode {
		case "auth":
			code, err = result(auth(args))
		case "__agent":
			code, err = result(serveAgent(args[0]))
		default:
			code, err = runClientMode(mode, args)
		}
		return err
	})
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)
	root.PersistentPreRunE = func(_ *cobra.Command, _ []string) error {
		if err := harden(); err != nil {
			code = 1
			return fmt.Errorf("cannot disable credential process dumps: %w", err)
		}
		return nil
	}
	root.SetArgs(routeCLIArgs(root, args))
	err := root.Execute()
	if err != nil && code == 0 {
		code = 2
	}
	return code, err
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
		return errors.New("usage: ssh-sudo auth login|unlock|status|lock|forget|stop|restart")
	}
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	action, rest := args[0], args[1:]
	switch action {
	case "restart":
		if len(rest) != 0 {
			return errors.New("auth restart does not accept arguments; it clears ALL grants")
		}
		if err := restartAgent(dir); err != nil {
			return err
		}
		fmt.Printf("Password agent restarted with %s. All previous passwords and host overrides were cleared; run auth login again.\n", processVersion)
		return nil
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
			fmt.Printf("CLI: %s\n", processVersion)
			if r.Agent != nil {
				fmt.Printf("Agent: %s, PID %d, started %s\n", r.Agent.versionInfo, r.Agent.PID, r.Agent.StartedAt.Format(time.RFC3339))
			} else {
				fmt.Printf("Agent: unknown build (protocol %d)\n", r.Version)
			}
			if err := agentVersionError(r); err != nil {
				fmt.Printf("Update required: %s\n", err)
			}
			if len(r.Grants) == 0 {
				fmt.Println("No active grants.")
			}
			for _, g := range r.Grants {
				if g.Blocked {
					if g.Target == defaultTarget {
						fmt.Printf("%s  expired (password cleared)\n", targetLabel(g.Target))
					} else {
						fmt.Printf("%s  blocked (locked or expired; default disabled)\n", g.Target)
					}
				} else {
					fmt.Printf("%s  expires %s\n", targetLabel(g.Target), g.Expires.Format(time.RFC3339))
				}
			}
		} else {
			fmt.Println("Password agent stopped.")
		}
		return nil
	case "lock", "forget":
		_, rest, err = parseAuthOptions(action, rest)
		if err != nil {
			return err
		}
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
		opts, sshArgs, err := parseAuthOptions(action, rest)
		if err != nil {
			return err
		}
		key, err := authTarget(sshArgs)
		if err != nil {
			return err
		}
		return login(dir, key, opts.TTL, opts.RestartAgent)
	default:
		return fmt.Errorf("unknown auth action %q", action)
	}
}

func authTarget(args []string) (string, error) {
	if len(args) == 1 && args[0] == "--default" {
		return defaultTarget, nil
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

func login(dir, key string, ttl time.Duration, restart bool) error {
	// Keep password entry separate from stdin so a pipe cannot supply a secret.
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("a controlling terminal is required; run auth login in your own terminal")
	}
	defer tty.Close()
	// Start the agent before entering secret mode, without putting process startup
	// or its long-lived wait goroutine in the credential's temporary scope.
	if err := ensureAgent(dir); err != nil {
		if !restart || errorKind(err, "") != "agent_version_mismatch" {
			return err
		}
		if err := restartAgent(dir); err != nil {
			return err
		}
		fmt.Fprintln(tty, "Agent replaced with this executable; ALL previous passwords and host overrides were cleared.")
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
	opts, target, err := parseAuthOptions("login", args)
	return opts.TTL, target, err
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
