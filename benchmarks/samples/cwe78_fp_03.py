import shlex
import subprocess

def echo_quoted(user_val: str):
    return subprocess.run(f"echo {shlex.quote(user_val)}", shell=True, check=True)
