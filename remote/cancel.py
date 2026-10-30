import os
import signal
import sys

command_id = sys.argv[1]
if len(command_id) != 16 or any(c not in "0123456789abcdef" for c in command_id):
    sys.exit(125)
path = os.path.join(os.path.dirname(os.path.realpath(__file__)), command_id + ".pid")
try:
    with open(path) as f:
        pid = int(f.read(32))
    if pid <= 1:
        sys.exit(125)
    os.kill(pid, signal.SIGTERM)
except (FileNotFoundError, ProcessLookupError):
    pass
