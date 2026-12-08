import subprocess

def get_python_version():
    return subprocess.run(["python3", "--version"], capture_output=True, text=True)
