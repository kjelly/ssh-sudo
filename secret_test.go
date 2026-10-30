package main

import "testing"

func TestSecretScopeBehavior(t *testing.T) {
	calls := 0
	withSecret(func() { calls++ })
	if calls != 1 {
		t.Fatal("secret scope did not execute exactly once")
	}
	var caught any
	func() {
		defer func() { caught = recover() }()
		withSecret(func() { panic("synthetic test panic") })
	}()
	if caught != "synthetic test panic" {
		t.Fatal("secret scope changed panic propagation")
	}
}
