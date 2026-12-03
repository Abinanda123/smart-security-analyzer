import os

def check_nginx():
    return os.system("systemctl status nginx")
