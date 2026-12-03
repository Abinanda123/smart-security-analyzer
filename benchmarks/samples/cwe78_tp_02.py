import os

def read_log(logfile: str) -> str:
    with os.popen(f"cat /var/log/{logfile}") as pipe:
        return pipe.read()
