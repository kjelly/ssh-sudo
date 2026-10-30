//go:build !goexperiment.runtimesecret

package main

// Regular builds retain explicit buffer clearing and process dump protection.
func withSecret(f func()) { f() }

func runtimeSecretSupported() bool { return false }
