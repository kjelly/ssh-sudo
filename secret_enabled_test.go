//go:build goexperiment.runtimesecret

package main

import (
	"runtime/secret"
	"testing"
)

func TestRuntimeSecretScope(t *testing.T) {
	if secret.Enabled() {
		t.Fatal("test unexpectedly starts in secret mode")
	}
	var inside, nested, afterNested bool
	withSecret(func() {
		inside = secret.Enabled()
		withSecret(func() { nested = secret.Enabled() })
		afterNested = secret.Enabled()
	})
	if inside != runtimeSecretSupported() || nested != inside || afterNested != inside || secret.Enabled() {
		t.Fatal("secret mode did not match supported platform or restore after scope exit")
	}
	// Each newly started worker enters explicitly, including Go 1.26 where
	// secret mode is not inherited by new goroutines.
	result := make(chan bool, 1)
	go func() {
		withSecret(func() { result <- secret.Enabled() })
	}()
	if enabled := <-result; enabled != runtimeSecretSupported() {
		t.Fatal("worker did not enter secret mode")
	}
}
