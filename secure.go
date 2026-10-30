//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

func validPassword(b []byte) error {
	if len(b) == 0 || len(b) > 4096 || bytes.ContainsAny(b, "\r\n\x00") {
		return errors.New("password must be 1–4096 bytes without newline or NUL")
	}
	return nil
}

func runtimeDir() (string, error) {
	dir := os.Getenv("SSH_SUDO_RUNTIME_DIR")
	if dir == "" {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(xdg) {
			dir = filepath.Join(xdg, "ssh-sudo")
		} else {
			dir = filepath.Join("/tmp", "ssh-sudo-"+uidString())
		}
	}
	if !filepath.IsAbs(dir) {
		return "", errors.New("SSH_SUDO_RUNTIME_DIR must be absolute")
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	return dir, checkPrivateDir(dir)
}

func checkPrivateDir(dir string) error {
	if err := checkOwnedDir(dir); err != nil {
		return err
	}
	if len(filepath.Join(dir, "bridge-0123456789abcdef.sock")) > 100 {
		return errors.New("runtime directory path is too long for a Unix socket")
	}
	return nil
}

func checkOwnedDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || st.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("runtime directory %s must be a real directory owned by you with mode 0700", dir)
	}
	// An attacker must not be able to replace the directory through an unsafe
	// ancestor. Root-owned sticky /tmp and macOS's /tmp symlink are supported.
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return err
	}
	for {
		p, err := os.Stat(parent)
		if err != nil {
			return err
		}
		st, ok := p.Sys().(*syscall.Stat_t)
		if !ok || (st.Uid != 0 && st.Uid != uint32(os.Getuid())) ||
			(p.Mode().Perm()&0022 != 0 && p.Mode()&os.ModeSticky == 0) {
			return fmt.Errorf("runtime directory has unsafe ancestor %s", parent)
		}
		if next := filepath.Dir(parent); next != parent {
			parent = next
		} else {
			break
		}
	}
	return nil
}
