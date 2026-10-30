import base64
import json
import os
import resource
import socket
import sys

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
try:
    command_id = os.environ["SSH_SUDO_COMMAND_ID"]
    if len(command_id) != 16 or any(c not in "0123456789abcdef" for c in command_id):
        raise ValueError("invalid command ID")
    grant_path = os.path.join(os.path.dirname(os.path.realpath(__file__)), command_id + ".grant")
    with open(grant_path, "r", encoding="ascii") as f:
        token = f.read(65)
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        raise ValueError("invalid command grant")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(os.environ["SSH_SUDO_SOCKET"])
        s.sendall(json.dumps({"id": os.environ["SSH_SUDO_REQUEST_ID"],
                             "command_id": command_id, "token": token}).encode() + b"\n")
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
