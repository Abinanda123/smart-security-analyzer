import os

def get_uptime() -> str:
    with os.popen("uptime") as p:
        return p.read()
