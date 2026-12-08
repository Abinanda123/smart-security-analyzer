import subprocess

def ping_safe(host: str):
    return subprocess.Popen(["ping", "-c", "1", host])
