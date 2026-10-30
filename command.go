package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const rootDescription = `OpenSSH with a memory-only sudo password agent and investigation audit logs.

Use 'ssh' to name any SSH destination explicitly, including hosts called
doctor, exec, session, auth, ssh or help. The shorthand 'ssh-sudo HOST COMMAND'
is preserved, but a leading subcommand name selects that subcommand.
'ssh-sudo -- HOST COMMAND' always selects ordinary SSH mode.

Run auth login/unlock yourself, outside terminal recordings. Coding agents can
then run ssh, exec, doctor or session without receiving the password. Passwords
stay in the local agent's memory until expiry/lock/stop; no keyring is used.

Existing agents must match this executable. 'auth status' reports versions.
Use 'auth restart' or 'auth login --restart-agent' in your own terminal to
replace a mismatched agent; replacement clears ALL passwords/host overrides.

SSH authentication defaults to BatchMode. Remote requirements: Bash, Python 3,
sudo and OpenSSH Unix socket forwarding. Absolute /usr/bin/sudo and PATH resets
bypass the sudo wrapper. Same-UID processes, the remote account and root remain
trusted. lock stops password delivery, not remote sudo timestamps/processes.`

const clientDescription = `Client flags belong before HOST; HOST and the complete remote command then
pass through unchanged. Supported OpenSSH short options (-p, -i, -F, -J, -t,
-o, etc.) are forwarded to OpenSSH. Use -t for interactive top/nvim commands.

The default command timeout is 5m; interactive shells have no default timeout.
Password delivery is scoped to the active command for at most 15m, including
interactive shells; finishing or canceling the command revokes its grant.
Timeouts request remote cancellation; privileged/detached processes may remain.
Each investigation creates private events.jsonl audit logs. Passwords, stdin,
outputs, free-form diagnostics and raw commands are excluded by default.
Raw commands require --record-command. JSON/results may contain sensitive output.
JSON captures at most 1 MiB per stream and reports truncation; non-UTF8 bytes use
stdout_base64/stderr_base64. Normal SSH streaming is not truncated.

Exit codes: remote status; 124 timeout; 125 audit/result failure; 130 canceled;
255 connection/preparation failure. Read error_type to distinguish remote codes.`

// Cobra owns command selection/help; leaves preserve OpenSSH's positional
// boundary instead of letting an interspersed flag parser consume remote argv.
func newRootCommand(invoke func(string, []string) error) *cobra.Command {
	root := &cobra.Command{
		Version: processVersion.String(),
		Use:     "ssh-sudo", Short: "OpenSSH with a memory-only sudo agent and audit records",
		Long:          rootDescription + fmt.Sprintf("\n\nruntime/secret protection: %t (build-time feature)", runtimeSecretSupported()),
		Example:       "  ssh-sudo ssh doctor 'uptime'\n  ssh-sudo -- doctor 'uptime'\n  ssh-sudo exec --json doctor 'sudo id'\n  ssh-sudo doctor prod --json\n  ssh-sudo auth login --default --ttl 30m",
		SilenceErrors: true, SilenceUsage: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	// Cobra's default -v version shorthand would steal OpenSSH's verbose flag.
	root.Flags().Bool("version", false, "Show this executable's version, build fingerprint and agent protocol")
	root.CompletionOptions.DisableDefaultCmd = true
	for _, entry := range []struct {
		name, use, short, long, example string
		noCommand                       bool
	}{
		{"ssh", "ssh [client options] [ssh options] HOST [COMMAND [ARG...]]", "Connect to any SSH host, including names that match subcommands", clientDescription,
			"  ssh-sudo ssh doctor 'uptime'\n  ssh-sudo ssh -t auth 'sudo top'\n  ssh-sudo -- exec 'printf hello'", false},
		{"exec", "exec [client options] [ssh options] HOST COMMAND [ARG...]", "Execute a remote command, optionally returning JSON", clientDescription,
			"  ssh-sudo exec --json --timeout 30s --task-id case-1 prod 'sudo id'\n  ssh-sudo exec --json -- doctor 'printf hello'", false},
		{"doctor", "doctor [client options] [ssh options] HOST [--json]", "Check SSH, remote prerequisites, forwarding and sudo authentication",
			"Checks SSH, Bash, Python 3, sudo, end-to-end forwarding, cached authorization\nand 'sudo -k -v'. This validates credentials, not every sudoers permission.\nMissing cache is a warning if sudo validation does not require a password.\nThis mode has no remote command, so client flags may also follow HOST.\n\n" + clientDescription,
			"  ssh-sudo doctor prod --json\n  ssh-sudo doctor --json -- doctor", true},
		{"session", "session [client options] [ssh options] HOST", "Run JSONL investigation requests over one shared SSH connection",
			"Read JSONL requests from stdin or --commands. Each line contains command and\noptional id, timeout, label and stdin_base64. Each result contains the caller's\nid as request_id and a unique audit command id. EOF closes the investigation.\n\nExample request:\n  {\"id\":\"logs\",\"command\":\"sudo journalctl -n 20 --no-pager\",\"timeout\":\"30s\"}\n\nEach command starts a fresh shell: cwd/env do not persist. Commands share one\nSSH transport/helper set. Nonzero commands do not stop later requests; transport\nor audit failure does. session exits 1 if any request/command failed.\nThis mode has no remote command in argv, so flags may also follow HOST.\n\n" + clientDescription,
			"  ssh-sudo session --commands investigation.jsonl --task-id case-1 prod\n  ssh-sudo session --commands investigation.jsonl -- doctor", true},
	} {
		entry := entry
		cmd := &cobra.Command{Use: entry.use, Short: entry.short, Long: entry.long, Example: entry.example,
			DisableFlagParsing: true, Args: cobra.ArbitraryArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if leafHelpRequested(args, entry.noCommand, cmd.Flags()) {
					return cmd.Help()
				}
				return invoke(entry.name, args)
			},
		}
		opts := defaultClientOptions()
		bindClientFlags(cmd.Flags(), &opts)
		root.AddCommand(cmd)
	}
	auth := &cobra.Command{Use: "auth", Short: "Manage memory-only sudo password grants", Long: "Manage host-specific credentials and a default for all hosts without an override.\nHost expiry/lock blocks the default until auth forget removes the override.\nRun login/unlock in your own terminal; never pass passwords in argv or files.", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	for _, action := range []string{"login", "unlock", "status", "lock", "forget", "stop", "restart"} {
		action := action
		usage, description := authUsage(action)
		long := description
		switch action {
		case "restart":
			long += "\n\nStop the existing agent, wait for its lock to be released, then start this\nexecutable as a new agent. No passwords or host overrides are transferred.\nRecreate required grants/exclusions yourself; active investigations lose\nsubsequent password delivery. Run auth login afterward in your own terminal."
		case "status":
			long += "\n\nReport CLI/agent build fingerprints, protocol, runtime/secret protection, PID,\nstart time and grants. A mismatch shows replacement instructions without\nrestarting or clearing credentials. Legacy agents can also be inspected."
		case "stop":
			long += "\n\nAvailable even when agent versions differ. This stops password delivery\nfor active investigations and destroys all cached grants."
		default:
			long += "\n\nUse supported OpenSSH options to identify the account/host. '--' ends options;\na host after it is always a destination, even when named doctor/auth/help.\nHost-specific lock blocks default fallback; forget permits it again.\nPasswords remain memory-only and must be re-entered after expiry or lock."
		}
		cmd := &cobra.Command{Use: usage, Short: description, Long: long, DisableFlagParsing: true, Args: cobra.ArbitraryArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if leafHelpRequested(args, true, cmd.Flags()) {
					return cmd.Help()
				}
				return invoke("auth", append([]string{action}, args...))
			},
		}
		opts := defaultAuthOptions()
		bindAuthFlags(cmd.Flags(), &opts, action)
		auth.AddCommand(cmd)
	}
	root.AddCommand(auth)
	root.AddCommand(&cobra.Command{Use: "__agent RUNTIME_DIR", Hidden: true, DisableFlagParsing: true, Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error { return invoke("__agent", args) }})
	root.InitDefaultHelpCmd()
	return root
}

func authUsage(action string) (string, string) {
	switch action {
	case "login":
		return "login [ssh options] HOST | --default [--ttl 30m]", "Read a hidden sudo password and authorize it (default TTL 15m, max 24h)"
	case "unlock":
		return "unlock [ssh options] HOST | --default [--ttl 30m]", "Re-enter a sudo password to renew an expired or locked grant"
	case "status":
		return "status", "Show CLI/agent versions and grants without passwords; report any required restart"
	case "restart":
		return "restart", "Replace the agent with this executable; clear ALL passwords/host overrides and interrupt password delivery"
	case "lock":
		return "lock [ssh options] HOST | --default | --all", "Clear credentials; a host-specific lock also blocks the default"
	case "forget":
		return "forget [ssh options] HOST | --default | --all", "Remove a host override so an active default may be used"
	default:
		return "stop", "Clear all credentials and stop the password agent"
	}
}

// Route only the first token, before Cobra's recursive command discovery. It
// must never discover a subcommand inside a hostname, SSH flag value or command.
func routeCLIArgs(root *cobra.Command, args []string) []string {
	if len(args) == 0 {
		return nil
	}
	if args[0] == "--help" || args[0] == "-h" || args[0] == "--version" {
		return append([]string(nil), args...)
	}
	for _, cmd := range root.Commands() {
		if args[0] == cmd.Name() || cmd.HasAlias(args[0]) {
			return append([]string(nil), args...)
		}
	}
	return append([]string{"ssh"}, args...)
}

func leafHelpRequested(args []string, noCommand bool, flags *pflag.FlagSet) bool {
	hostSeen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return false
		}
		if hostSeen && !noCommand {
			return false
		}
		if a == "--help" || a == "-h" {
			return true
		}
		if strings.HasPrefix(a, "--") {
			name, _, attached := strings.Cut(a[2:], "=")
			flag := flags.Lookup(name)
			if !attached && flag != nil && flag.NoOptDefVal == "" {
				i++
			}
		} else if strings.HasPrefix(a, "-") && len(a) > 1 {
			for j := 1; j < len(a); j++ {
				if strings.ContainsRune("oBbcDEeFIiJLlmPpR", rune(a[j])) {
					if j+1 == len(a) {
						i++
					}
					break
				}
			}
		} else {
			hostSeen = true
		}
	}
	return false
}
