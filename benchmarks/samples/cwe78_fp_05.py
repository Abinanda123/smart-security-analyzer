import subprocess

def get_git_commit() -> bytes:
    return subprocess.check_output(["git", "rev-parse", "HEAD"])
