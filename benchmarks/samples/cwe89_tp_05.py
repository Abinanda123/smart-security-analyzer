def update_user_role(conn, role: str, uid: str):
    conn.execute("UPDATE users SET role = '" + role + "' WHERE id = " + uid)
