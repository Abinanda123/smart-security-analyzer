import operator

OPS = {"add": operator.add, "sub": operator.sub}

def safe_calc(op: str, a: int, b: int) -> int:
    return OPS[op](a, b)
