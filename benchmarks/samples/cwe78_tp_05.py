import subprocess

def search_syslog(pattern: str):
    return subprocess.call("grep {} /var/log/syslog".format(pattern), shell=True)
