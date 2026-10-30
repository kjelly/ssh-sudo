//go:build goexperiment.runtimesecret

package main

import (
	"runtime"
	"runtime/secret"
)

// Keep secret scopes synchronous and short. Go 1.26 does not propagate secret
// mode to new goroutines; each credential-handling goroutine enters explicitly.
func withSecret(f func()) { secret.Do(f) }

func runtimeSecretSupported() bool {
	return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
}
