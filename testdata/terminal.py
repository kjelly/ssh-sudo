"""Real controlling-PTY checks, with synthetic credentials only."""
import errno
import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios
import time

binary, mode, config = sys.argv[1:]
password = sys.stdin.buffer.read()
pid, master = pty.fork()
if pid == 0:
    target = ["--default"] if mode in ("default-login", "default-login-restart") else ["-F", config, "fixture"]
    if mode == "default-login-restart":
        target += ["--restart-agent"]
    os.execv(binary, [binary, "auth", "login"] + target + ["--ttl", "1m"])

transcript = bytearray()
deadline = time.monotonic() + 12
finished = False
try:
    while b"Sudo password for" not in transcript or termios.tcgetattr(master)[3] & termios.ECHO:
        if time.monotonic() >= deadline:
            raise AssertionError("password prompt did not become ready")
        if select.select([master], [], [], 0.02)[0]:
            transcript.extend(os.read(master, 4096))
    # Resize the real terminal while password input is active.
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
    if mode in ("login", "default-login", "default-login-restart"):
        os.write(master, password + b"\n")
    else:
        os.kill(pid, signal.SIGINT if mode == "interrupt" else signal.SIGTERM)
    while time.monotonic() < deadline:
        if select.select([master], [], [], 0.02)[0]:
            try:
                transcript.extend(os.read(master, 4096))
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited:
            finished = True
            break
    if not finished:
        raise AssertionError("CLI did not exit")
    if not termios.tcgetattr(master)[3] & termios.ECHO:
        raise AssertionError("terminal echo was not restored")
    if password in transcript:
        raise AssertionError("password appeared in terminal output")
    expected = {"login": 0, "default-login": 0, "default-login-restart": 0, "interrupt": 130, "terminate": 143}[mode]
    if os.waitstatus_to_exitcode(status) != expected:
        # Suppress the transcript to keep credential tests safe on failure.
        raise AssertionError("unexpected CLI exit code: " + str(os.waitstatus_to_exitcode(status)))
finally:
    if not finished:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(master)
