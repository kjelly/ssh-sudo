import base64
import json
import os
import resource
import socket
import sys

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(os.environ["SSH_SUDO_SOCKET"])
        s.sendall(json.dumps({"id": os.environ["SSH_SUDO_REQUEST_ID"],
                             "command_id": os.environ.get("SSH_SUDO_COMMAND_ID", "")}).encode() + b"\n")
        with s.makefile("rb") as f:
            line = f.readline(32769)
        if len(line) > 32768 or not line.endswith(b"\n"):
            raise ValueError("invalid password proxy response")
        response = json.loads(line)
        if response.get("error"):
            sys.exit("ssh-sudo: " + response["error"])
        password = base64.b64decode(response["password"], validate=True)
        sys.stdout.buffer.write(password + b"\n")
        sys.stdout.buffer.flush()
except (OSError, KeyError, ValueError):
    sys.exit("ssh-sudo: password channel unavailable")
