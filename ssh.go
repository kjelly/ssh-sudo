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
	"strings"
	"time"
)

type invocation struct {
	Options []string
	Host    string
	Command []string
}

func parseSSH(args []string) (invocation, error) {
	var inv invocation
	const withValue = "oBbcDEeFIiJLlmPpR"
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
			if strings.ContainsRune(withValue, rune(ch)) {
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

func commonOptions() []string {
	return []string{"-o", "RemoteCommand=none", "-o", "ForkAfterAuthentication=no", "-o", "PermitLocalCommand=no"}
}
func baseOptions() []string {
	return append(commonOptions(), "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no", "-o", "SessionType=default")
}
func resolveTarget(inv invocation) (string, error) {
	return resolveTargetBounded(context.Background(), inv, 10*time.Second)
}
func resolveTargetBounded(parent context.Context, inv invocation, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	args := append(baseOptions(), "-G")
	args = append(args, inv.Options...)
	args = append(args, "--", inv.Host)
	cmd := exec.Command("ssh", args...)
	var out captureWriter
	defer out.erase()
	p := runManaged(ctx, cmd, nil, &out, os.Stderr, false)
	if ctx.Err() != nil {
		return "", contextFailure(ctx, "connection_timeout")
	}
	if p.Code != 0 {
		return "", failure("ssh_config_failed", "cannot resolve SSH destination")
	}
	text, _, truncated := out.fields()
	if truncated {
		return "", failure("ssh_config_failed", "ssh -G output exceeded its limit")
	}
	var host, user, port string
	for _, line := range strings.Split(text, "\n") {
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
		return "", failure("ssh_config_failed", "ssh -G did not return hostname, user and port")
	}
	return user + "@" + net.JoinHostPort(host, port), nil
}

func nonce() (string, error) {
	var b [8]byte
	_, err := rand.Read(b[:])
	return hex.EncodeToString(b[:]), err
}
func shellQuote(s string) string           { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
func withoutTTY(options []string) []string { return filterSSHOptions(options, false, true) }
func filterSSHOptions(options []string, dropJump, dropTTY bool) []string {
	var out []string
	for i := 0; i < len(options); i++ {
		o := options[i]
		hasValue := len(o) == 2 && strings.ContainsRune("oBbcDEeFIiJLlmPpR", rune(o[1]))
		drop := dropTTY && (o == "-t" || o == "-T")
		if dropJump && strings.HasPrefix(o, "-J") {
			drop = true
		}
		if !drop {
			out = append(out, o)
		}
		if hasValue && i+1 < len(options) {
			i++
			if !drop {
				out = append(out, options[i])
			}
		}
	}
	return out
}
func hasTTYOption(options []string) bool {
	for _, o := range options {
		if o == "-T" || o == "-t" || strings.HasPrefix(strings.ToLower(o), "requesttty") {
			return true
		}
	}
	return false
}
