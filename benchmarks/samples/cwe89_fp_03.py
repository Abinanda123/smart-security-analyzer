def get_users_by_role(cursor, role: str):
    cursor.execute("SELECT * FROM users WHERE role = :role", {"role": role})
    return cursor.fetchall()
