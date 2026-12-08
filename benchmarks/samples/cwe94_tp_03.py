def dynamic_dispatch(op: str, x: str):
    return eval(f"calculate_{op}({x})")
