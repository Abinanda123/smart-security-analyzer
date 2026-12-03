import subprocess

def lookup_dns(domain: str):
    return subprocess.run(f"nslookup {domain}", shell=True, check=False)
