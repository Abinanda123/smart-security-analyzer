import ast

def parse_user_literal(user_data: str):
    return ast.literal_eval(user_data)
