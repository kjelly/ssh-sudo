package main

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCommandRoutingPreservesSSHArguments(t *testing.T) {
	remote := []string{"printf", "--help", "--json", "--version", "-n", "doctor", "auth", "--"}
	for _, host := range []string{"prod", "doctor", "exec", "session", "auth", "ssh", "help", "__agent"} {
		for _, prefix := range [][]string{{"--"}, {"ssh"}, {"exec", "--json", "--"}} {
			t.Run(fmt.Sprint(host, prefix), func(t *testing.T) {
				args := append(append(append([]string{}, prefix...), host), remote...)
				called := false
				root := newRootCommand(func(mode string, got []string) error {
					called = true
					wantMode := "ssh"
					if prefix[0] == "exec" {
						wantMode = "exec"
					}
					if mode != wantMode {
						t.Fatalf("mode=%s, want %s", mode, wantMode)
					}
					_, inv, err := parseClientOptions(got, false)
					if err != nil || inv.Host != host || !reflect.DeepEqual(inv.Command, remote) {
						t.Fatalf("host/remote argv changed: %+v, %v", inv, err)
					}
					return nil
				})
				root.SetArgs(routeCLIArgs(root, args))
				if err := root.Execute(); err != nil || !called {
					t.Fatalf("dispatch: called=%v err=%v", called, err)
				}
			})
		}
	}
	for _, args := range [][]string{
		{"prod", "doctor", "--help"},
		{"prod", "help", "auth"},
		{"-F", "doctor", "prod", "auth", "--help"},
		{"-i", "auth", "prod", "session"},
		{"-o", "doctor", "prod", "exec"},
		{"-F", "--help", "prod", "doctor"},
		{"-vvtt", "-p2222", "-Fdoctor", "prod", "--json"},
		{"-v", "prod", "--version"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			called := false
			root := newRootCommand(func(mode string, got []string) error {
				called = true
				if mode != "ssh" || !reflect.DeepEqual(got, args) {
					t.Fatalf("dispatch changed argv: %s %q", mode, got)
				}
				_, inv, err := parseClientOptions(got, false)
				if err != nil || inv.Host != "prod" {
					t.Fatalf("SSH parser: %+v %v", inv, err)
				}
				return nil
			})
			root.SetArgs(routeCLIArgs(root, args))
			if err := root.Execute(); err != nil || !called {
				t.Fatalf("called=%v err=%v", called, err)
			}
		})
	}
}

func TestGeneratedCommandHelp(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "Available Commands:"},
		{[]string{"--help"}, "ssh-sudo ssh doctor"},
		{[]string{"ssh", "--help"}, "--connect-timeout"},
		{[]string{"exec", "-h"}, "--result-file"},
		{[]string{"doctor", "prod", "--help"}, "sudo -k -v"},
		{[]string{"session", "--help"}, "--commands"},
		{[]string{"auth", "--help"}, "unlock"},
		{[]string{"auth", "login", "--help"}, "--ttl"},
		{[]string{"auth", "login", "--help"}, "--restart-agent"},
		{[]string{"auth", "restart", "--help"}, "ALL passwords/host overrides"},
		{[]string{"auth", "lock", "--help"}, "--all"},
		{[]string{"help", "doctor"}, "--json"},
		{[]string{"help", "auth", "login"}, "--default"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			root := newRootCommand(func(mode string, args []string) error { t.Fatalf("help invoked %s %q", mode, args); return nil })
			var out bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&out)
			root.SetArgs(routeCLIArgs(root, tc.args))
			if err := root.Execute(); err != nil || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("help failed: %v\n%s", err, out.String())
			}
		})
	}
}

func TestLocalOptionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		host    string
		command []string
		json    bool
	}{
		{[]string{"--json", "-F", "doctor", "--", "auth", "--help", "--json=false"}, "auth", []string{"--help", "--json=false"}, true},
		{[]string{"doctor", "--json", "--help"}, "doctor", []string{"--json", "--help"}, false},
		{[]string{"-F", "--help", "doctor", "help"}, "doctor", []string{"help"}, false},
	} {
		opts, inv, err := parseClientOptions(tc.args, false)
		if err != nil || opts.JSON != tc.json || inv.Host != tc.host || !reflect.DeepEqual(inv.Command, tc.command) {
			t.Fatalf("%q: %+v %+v %v", tc.args, opts, inv, err)
		}
		fs := localFlagSet("help-test")
		bindClientFlags(fs, &opts)
		if leafHelpRequested(tc.args, false, fs) {
			t.Fatalf("remote/option value mistaken for help: %q", tc.args)
		}
	}
	for _, action := range []string{"login", "unlock"} {
		opts, args, err := parseAuthOptions(action, []string{"-F", "--help", "doctor", "--ttl=30m"})
		if err != nil || opts.TTL != 30*time.Minute || !reflect.DeepEqual(args, []string{"-F", "--help", "doctor"}) {
			t.Fatalf("%s: %+v %q %v", action, opts, args, err)
		}
		opts, args, err = parseAuthOptions(action, []string{"--ttl", "30m", "--", "doctor"})
		if err != nil || opts.TTL != 30*time.Minute || !reflect.DeepEqual(args, []string{"--", "doctor"}) {
			t.Fatalf("explicit auth target: %+v %q %v", opts, args, err)
		}
	}
	for _, args := range [][]string{{"--default", "doctor"}, {"--all", "--default"}, {"--ttl", "1m", "doctor"}} {
		if _, _, err := parseAuthOptions("lock", args); err == nil {
			t.Fatalf("accepted invalid auth flags %q", args)
		}
	}
	if opts, _, err := parseClientOptions([]string{"--json", "--bogus", "host"}, false); err == nil || !opts.JSON {
		t.Fatal("invalid arguments lost JSON response mode")
	}
}
