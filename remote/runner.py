"""Bounded cancellation for a remote command; never reads a password."""
import os
import signal
import subprocess
import sys
import time

directory = os.path.dirname(os.path.realpath(__file__))
command_id, command = sys.argv[1:]
if len(command_id) != 16 or any(c not in "0123456789abcdef" for c in command_id):
    sys.exit(125)
state = os.path.join(directory, command_id + ".pid")
child = None
interrupted = False
exit_status = None

def request_stop(signum, frame):
    global interrupted
    interrupted = True
    if child is not None:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass

for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
    signal.signal(signum, request_stop)

try:
    child = subprocess.Popen(["bash", "--noprofile", "--norc", "-c", command], start_new_session=True)
    fd = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(str(os.getpid()))
    stop_deadline = None
    while child.poll() is None:
        if interrupted:
            if stop_deadline is None:
                stop_deadline = time.monotonic() + 0.3
                request_stop(signal.SIGTERM, None)
            elif time.monotonic() >= stop_deadline:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                break
        try:
            child.wait(timeout=0.05)
        except subprocess.TimeoutExpired:
            pass
    exit_status = 124 if interrupted else (child.returncode if child.returncode >= 0 else 128 - child.returncode)
    sys.exit(exit_status)
finally:
    if exit_status is not None:
        fd = os.open(os.path.join(directory, command_id + ".exit"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(str(exit_status))
    try:
        os.unlink(state)
    except FileNotFoundError:
        pass
