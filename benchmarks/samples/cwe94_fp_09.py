import json

def load_config(config_str: str) -> dict:
    return json.loads(config_str)
