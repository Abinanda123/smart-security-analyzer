import subprocess

def list_directory(target_dir: str):
    return subprocess.run(["ls", "-la", target_dir], shell=False, check=True)
