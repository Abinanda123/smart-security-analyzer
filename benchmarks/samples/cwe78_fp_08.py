import subprocess

def healthcheck():
    return subprocess.run("echo healthcheck_ok", shell=True, check=True)
