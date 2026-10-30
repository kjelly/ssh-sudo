package main

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed remote/setup.py
var setupPython string

//go:embed remote/sudo.py
var sudoPython string

//go:embed remote/askpass.py
var askpassPython string

//go:embed remote/runner.py
var runnerPython string

//go:embed remote/cancel.py
var cancelPython string

func setupCommand(dir string) string {
	// json.Marshal produces valid Python string literals for these ASCII sources.
	wrapper, _ := json.Marshal(sudoPython)
	askpass, _ := json.Marshal(askpassPython)
	runner, _ := json.Marshal(runnerPython)
	cancel, _ := json.Marshal(cancelPython)
	script := strings.ReplaceAll(setupPython, "WRAPPER_SOURCE", string(wrapper))
	script = strings.ReplaceAll(script, "ASKPASS_SOURCE", string(askpass))
	script = strings.ReplaceAll(script, "RUNNER_SOURCE", string(runner))
	script = strings.ReplaceAll(script, "CANCEL_SOURCE", string(cancel))
	return "python3 -c " + shellQuote(script) + " " + shellQuote(dir)
}

func wrappedCommand(dir, id, command string, tty bool) string {
	env := "env -u BASH_ENV -u ENV PATH=" + shellQuote(dir) + ":\"$PATH\" SSH_SUDO_SOCKET=" + shellQuote(dir+"/password.sock") + " SSH_SUDO_COMMAND_ID=" + shellQuote(id) + " "
	if command == "" {
		if tty {
			return env + "bash --noprofile --norc -i"
		}
		return env + "bash --noprofile --norc -s"
	}
	if tty {
		return env + "bash --noprofile --norc -c " + shellQuote(command)
	}
	return env + "python3 " + shellQuote(dir+"/runner") + " " + shellQuote(id) + " " + shellQuote(command)
}

func sessionCommand(dir string, command []string) string {
	// OpenSSH joins command arguments with spaces; do the same, preserving its API.
	child := "bash --noprofile --norc -c " + shellQuote(strings.Join(command, " "))
	if len(command) == 0 {
		child = "bash --noprofile --norc -i"
	}
	script := "trap " + shellQuote("rm -rf -- "+shellQuote(dir)) + " EXIT\n" +
		"trap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n" +
		"export PATH=" + shellQuote(dir) + ":\"$PATH\"\n" +
		"export SSH_SUDO_SOCKET=" + shellQuote(dir+"/password.sock") + "\n" + child + "\n"
	return "env -u BASH_ENV -u ENV bash --noprofile --norc -c " + shellQuote(script)
}
