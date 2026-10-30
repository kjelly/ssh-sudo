package main

import (
	"os/exec"
	"reflect"
	"slices"
	"testing"
)

func TestParseSSH(t *testing.T) {
	for _, tt := range []struct {
		args    []string
		options []string
		host    string
		command []string
	}{
		{[]string{"prod", "sudo id"}, nil, "prod", []string{"sudo id"}},
		{[]string{"-vv", "-p2222", "-i", "key file", "user@host", "sudo", "id"}, []string{"-v", "-v", "-p2222", "-i", "key file"}, "user@host", []string{"sudo", "id"}},
		{[]string{"-o", "ProxyJump=jump", "--", "prod"}, []string{"-o", "ProxyJump=jump"}, "prod", nil},
		{[]string{"-Fconfig", "-tt", "prod"}, []string{"-Fconfig", "-t", "-t"}, "prod", nil},
	} {
		inv, err := parseSSH(tt.args)
		if err != nil || inv.Host != tt.host || !slices.Equal(inv.Options, tt.options) || !slices.Equal(inv.Command, tt.command) {
			t.Fatalf("parse %q: inv=%+v err=%v", tt.args, inv, err)
		}
	}
	for _, args := range [][]string{nil, {"-p"}, {"-N", "prod"}, {"-f", "prod"}, {"-W", "host:22", "prod"}, {"--", "-host"}, {"--unknown", "prod"}} {
		if _, err := parseSSH(args); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
}

func TestTTL(t *testing.T) {
	for _, ttl := range []string{"0", "-1s", "25h", "garbage"} {
		if _, _, err := parseTTL([]string{"prod", "--ttl", ttl}); err == nil {
			t.Fatalf("accepted TTL %s", ttl)
		}
	}
	ttl, args, err := parseTTL([]string{"-p", "2222", "prod", "--ttl", "30m"})
	if err != nil || ttl.Minutes() != 30 || !reflect.DeepEqual(args, []string{"-p", "2222", "prod"}) {
		t.Fatal("TTL parsing changed SSH arguments")
	}
}

func TestDefaultAuthTarget(t *testing.T) {
	if key, err := authTarget([]string{"--default"}); err != nil || key != defaultTarget {
		t.Fatal("default target was not recognized")
	}
	for _, args := range [][]string{{"--default", "host"}, {"-p", "22", "--default"}, {"--default", "--default"}} {
		if _, err := authTarget(args); err == nil {
			t.Fatalf("accepted ambiguous default target arguments %q", args)
		}
	}
}

func TestShellEscaping(t *testing.T) {
	// The command is nested as a single quoted argument, with no substitution.
	command := "printf '%s\\n' \"a'b\" '$HOME' '$(whoami)'"
	session := sessionCommand(t.TempDir(), []string{command})
	out, err := exec.Command("bash", "-c", session).CombinedOutput()
	if err != nil || string(out) != "a'b\n$HOME\n$(whoami)\n" {
		t.Fatalf("shell quoting changed command: %v %s", err, out)
	}
	if shellQuote("a'b") != "'a'\"'\"'b'" {
		t.Fatal("incorrect single quote escape")
	}
}
