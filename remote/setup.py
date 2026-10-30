import os
import shutil
import sys

directory = sys.argv[1]
sudo = shutil.which("sudo")
if not sudo or not shutil.which("bash"):
    sys.exit("ssh-sudo: remote sudo and bash are required")
os.mkdir(directory, 0o700)
try:
    wrapper = WRAPPER_SOURCE.replace("REAL_SUDO_PLACEHOLDER", repr(os.path.realpath(sudo)))
    for name, source in (("sudo", wrapper), ("askpass", ASKPASS_SOURCE),
                         ("runner", RUNNER_SOURCE), ("cancel", CANCEL_SOURCE)):
        path = os.path.join(directory, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        with os.fdopen(fd, "w") as f:
            f.write("#!" + sys.executable + "\n" + source)
except BaseException:
    shutil.rmtree(directory)
    raise
