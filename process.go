package main

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
)

type processResult struct {
	Code int
	Err  error
}

// Non-interactive subprocesses get their own process group, including their
// ProxyCommand children. Interactive ssh stays in the terminal foreground group.
func runManaged(ctx context.Context, cmd *exec.Cmd, input io.Reader, output, diagnostic io.Writer, interactive bool) processResult {
	if err := ctx.Err(); err != nil {
		return processResult{Code: 124, Err: err}
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, diagnostic
	if !interactive {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return processResult{Code: 255, Err: err}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		code, raw := exitCode(err)
		return processResult{Code: code, Err: raw}
	case <-ctx.Done():
		if interactive {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		} else {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		timer := time.NewTimer(300 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			if interactive {
				_ = cmd.Process.Kill()
			} else {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			<-done
		}
		return processResult{Code: 124, Err: ctx.Err()}
	}
}

func contextFailure(ctx context.Context, timeoutKind string) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return failure("canceled", "operation canceled")
	}
	return failure(timeoutKind, "operation timed out")
}
