import os
import sys
import uuid

real_sudo = REAL_SUDO_PLACEHOLDER
env = os.environ.copy()
env["SUDO_ASKPASS"] = os.path.join(os.path.dirname(os.path.realpath(__file__)), "askpass")
# One password delivery per sudo invocation. A PAM retry receives an error.
env["SSH_SUDO_REQUEST_ID"] = uuid.uuid4().hex
os.execve(real_sudo, [real_sudo, "-A"] + sys.argv[1:], env)
