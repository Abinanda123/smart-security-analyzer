import subprocess

def archive_folder(folder_path: str):
    return subprocess.Popen("tar -czf backup.tar.gz " + folder_path, shell=True)
