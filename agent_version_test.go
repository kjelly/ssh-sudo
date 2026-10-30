package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOldAgentRequiresRestart(t *testing.T) {
	dir := privateTestDir(t)
	l, err := listenPrivate(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		var q request
		if readJSON(c, &q) == nil {
			writeJSON(c, response{}) // Old agents do not report a version.
		}
	}()
	err = ensureAgent(dir)
	if err == nil || !strings.Contains(err.Error(), "auth stop") {
		t.Fatal("old agent did not produce a clear restart instruction")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("old-agent test did not finish")
	}
}
