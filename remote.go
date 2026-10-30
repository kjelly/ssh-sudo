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

func setupCommand(dir string) string {
	// json.Marshal produces valid Python string literals for these ASCII sources.
	wrapper, _ := json.Marshal(sudoPython)
	askpass, _ := json.Marshal(askpassPython)
	script := strings.ReplaceAll(setupPython, "WRAPPER_SOURCE", string(wrapper))
	script = strings.ReplaceAll(script, "ASKPASS_SOURCE", string(askpass))
	return "python3 -c " + shellQuote(script) + " " + shellQuote(dir)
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
