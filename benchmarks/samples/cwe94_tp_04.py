def execute_user_script(user_script: str):
    code_obj = compile(user_script, "<string>", "exec")
    exec(code_obj)
