import subprocess

def check_disk_space():
    return subprocess.call(["df", "-h"], shell=False)
