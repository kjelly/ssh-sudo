"""Interactive SSH session and resize with a real PTY; synthetic fixture only."""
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

binary, config = sys.argv[1:]
pid, master = pty.fork()
if pid == 0:
    os.execv(binary, [binary, "-F", config, "fixture"])
transcript = bytearray()
deadline = time.monotonic() + 15
finished = False
sent = False
try:
    while time.monotonic() < deadline:
        if select.select([master], [], [], 0.02)[0]:
            try:
                transcript.extend(os.read(master, 4096))
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
        if not sent and b"$ " in transcript:
            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 110, 0, 0))
            os.kill(pid, signal.SIGWINCH)
            os.write(master, b"sudo id -u; exit\n")
            sent = True
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited:
            finished = True
            break
    if not finished:
        safe = bytes(transcript[-4000:]).replace(b"integration-fixture-only", b"<redacted>")
        raise AssertionError("interactive SSH did not exit: " + repr(safe))
    if os.waitstatus_to_exitcode(status) != 0 or b"\r\n0\r\n" not in transcript:
        safe = bytes(transcript[-4000:]).replace(b"integration-fixture-only", b"<redacted>")
        raise AssertionError("interactive sudo failed: " + repr(safe))
    if not termios.tcgetattr(master)[3] & termios.ECHO:
        raise AssertionError("interactive SSH did not restore terminal echo")
finally:
    if not finished:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(master)
