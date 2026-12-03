import os

def ping_host(host_ip: str):
    return os.system("ping -c 1 " + host_ip)
