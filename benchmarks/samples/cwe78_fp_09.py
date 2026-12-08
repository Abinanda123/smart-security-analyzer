import shlex
import subprocess

def stat_file(filename: str):
    return subprocess.Popen(f"stat {shlex.quote(filename)}", shell=True)
