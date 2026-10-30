package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

type clientOptions struct {
	JSON            bool
	ConnectTimeout  time.Duration
	Timeout         time.Duration
	TimeoutSet      bool
	SessionTimeout  time.Duration
	AuditDir        string
	TaskID          string
	Label           string
	RecordCommand   bool
	ResultFile      string
	CommandsFile    string
	InteractiveAuth bool
}

func defaultClientOptions() clientOptions {
	return clientOptions{ConnectTimeout: 10 * time.Second, Timeout: 5 * time.Minute, SessionTimeout: 30 * time.Minute}
}

// The same declarations drive generated help and actual local flag parsing.
func bindClientFlags(fs *pflag.FlagSet, opts *clientOptions) {
	fs.BoolVar(&opts.JSON, "json", opts.JSON, "Return structured JSON; capture command output")
	fs.DurationVar(&opts.ConnectTimeout, "connect-timeout", opts.ConnectTimeout, "SSH config/connection/helper timeout (max 24h)")
	fs.DurationVar(&opts.Timeout, "timeout", opts.Timeout, "Command timeout (max 24h; 0 disables it)")
	fs.DurationVar(&opts.SessionTimeout, "session-timeout", opts.SessionTimeout, "Session processing/idle timeout (max 24h)")
	fs.StringVar(&opts.AuditDir, "audit-dir", opts.AuditDir, "Private audit root (default SSH_SUDO_AUDIT_DIR or user state directory)")
	fs.StringVar(&opts.TaskID, "task-id", opts.TaskID, "Investigation ID for correlating audit events")
	fs.StringVar(&opts.Label, "label", opts.Label, "Description to include in the audit")
	fs.BoolVar(&opts.RecordCommand, "record-command", opts.RecordCommand, "Include raw commands in audit logs (may contain secrets)")
	fs.StringVar(&opts.ResultFile, "result-file", opts.ResultFile, "Save full result JSON in a new private file")
	fs.StringVar(&opts.CommandsFile, "commands", opts.CommandsFile, "session: read JSONL requests from this file")
	fs.BoolVar(&opts.InteractiveAuth, "interactive-auth", opts.InteractiveAuth, "Allow native SSH authentication prompts (incompatible with JSON)")
}

func localFlagSet(name string) *pflag.FlagSet {
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// Extract only wrapper long options. OpenSSH options and everything after the
// destination are opaque to pflag; its short flag and interspersed semantics
// differ from OpenSSH's. doctor/session/auth have no remote argv.
func partitionOptions(args []string, fs *pflag.FlagSet, noCommand bool) (localArgs, sshArgs []string, err error) {
	hostSeen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || (hostSeen && !noCommand) {
			sshArgs = append(sshArgs, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "--") {
			name, _, attached := strings.Cut(a[2:], "=")
			flag := fs.Lookup(name)
			if flag == nil {
				return localArgs, sshArgs, fmt.Errorf("unknown option --%s", name)
			}
			localArgs = append(localArgs, a)
			if !attached && flag.NoOptDefVal == "" {
				i++
				if i == len(args) {
					return localArgs, sshArgs, fmt.Errorf("--%s requires a value", name)
				}
				localArgs = append(localArgs, args[i])
			}
			continue
		}
		sshArgs = append(sshArgs, a)
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			for j := 1; j < len(a); j++ {
				if strings.ContainsRune("oBbcDEeFIiJLlmPpR", rune(a[j])) {
					if j+1 == len(a) {
						i++
						if i == len(args) {
							return localArgs, sshArgs, fmt.Errorf("SSH option %s requires a value", a)
						}
						sshArgs = append(sshArgs, args[i])
					}
					break
				}
			}
		} else {
			hostSeen = true
		}
	}
	return localArgs, sshArgs, nil
}

func parseClientOptions(args []string, noCommand bool) (clientOptions, invocation, error) {
	opts := defaultClientOptions()
	fs := localFlagSet("client")
	bindClientFlags(fs, &opts)
	localArgs, sshArgs, err := partitionOptions(args, fs, noCommand)
	// Parse even the valid prefix when extraction fails so --json still requests
	// a structured invalid_arguments response.
	if parseErr := fs.Parse(localArgs); parseErr != nil {
		return opts, invocation{}, parseErr
	}
	if err != nil {
		return opts, invocation{}, err
	}
	opts.TimeoutSet = fs.Changed("timeout")
	for name, d := range map[string]time.Duration{"connect-timeout": opts.ConnectTimeout, "timeout": opts.Timeout, "session-timeout": opts.SessionTimeout} {
		if d < 0 || d > 24*time.Hour || (d == 0 && name != "timeout") {
			return opts, invocation{}, fmt.Errorf("--%s must be a duration up to 24h (only --timeout allows zero)", name)
		}
	}
	for _, name := range []string{"audit-dir", "task-id", "label", "result-file", "commands"} {
		if fs.Changed(name) && fs.Lookup(name).Value.String() == "" {
			return opts, invocation{}, fmt.Errorf("--%s requires a nonempty value", name)
		}
	}
	inv, err := parseSSH(sshArgs)
	if err != nil {
		return opts, inv, err
	}
	if noCommand && len(inv.Command) != 0 {
		return opts, inv, errors.New("this mode does not accept a remote command in argv")
	}
	if len(opts.TaskID) > 256 || len(opts.Label) > 1024 {
		return opts, inv, errors.New("task ID or label is too long")
	}
	if opts.JSON && opts.InteractiveAuth {
		return opts, inv, errors.New("--json cannot use interactive SSH authentication")
	}
	return opts, inv, nil
}

type authOptions struct {
	TTL          time.Duration
	Default      bool
	All          bool
	RestartAgent bool
}

func defaultAuthOptions() authOptions { return authOptions{TTL: 15 * time.Minute} }

func bindAuthFlags(fs *pflag.FlagSet, opts *authOptions, action string) {
	if action == "login" || action == "unlock" {
		fs.DurationVar(&opts.TTL, "ttl", opts.TTL, "Grant lifetime (greater than zero, max 24h)")
		fs.BoolVar(&opts.RestartAgent, "restart-agent", false, "Replace a mismatched agent before login; clears ALL passwords/host overrides and interrupts password delivery")
	}
	if action == "login" || action == "unlock" || action == "lock" || action == "forget" {
		fs.BoolVar(&opts.Default, "default", false, "Select the default for all hosts/users without an override")
	}
	if action == "lock" || action == "forget" {
		fs.BoolVar(&opts.All, "all", false, "Clear all credentials and host overrides")
	}
}

func parseAuthOptions(action string, args []string) (authOptions, []string, error) {
	opts := defaultAuthOptions()
	fs := localFlagSet("auth " + action)
	bindAuthFlags(fs, &opts, action)
	localArgs, sshArgs, err := partitionOptions(args, fs, true)
	if err != nil {
		return opts, nil, err
	}
	if err := fs.Parse(localArgs); err != nil {
		return opts, nil, err
	}
	if opts.TTL <= 0 || opts.TTL > 24*time.Hour {
		return opts, nil, errors.New("TTL must be greater than zero and at most 24h")
	}
	if opts.Default || opts.All {
		if (opts.Default && opts.All) || len(sshArgs) != 0 {
			return opts, nil, errors.New("--default/--all cannot be combined with each other, a destination or SSH options")
		}
		if opts.Default {
			return opts, []string{"--default"}, nil
		}
		return opts, []string{"--all"}, nil
	}
	return opts, sshArgs, nil
}

func secondsOption(d time.Duration) string {
	n := int64((d + time.Second - 1) / time.Second)
	if n < 1 {
		n = 1
	}
	return strconv.FormatInt(n, 10)
}
