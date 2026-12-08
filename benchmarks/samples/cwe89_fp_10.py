def get_session(cursor, token: str):
    cursor.execute("SELECT * FROM sessions WHERE token = %s AND active = 1", (token,))
    return cursor.fetchone()
