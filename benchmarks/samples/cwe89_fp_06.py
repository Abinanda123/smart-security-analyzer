ALLOWED_TABLES = {"users", "orders"}

def query_allowed_table(cursor, table_name: str, uid: int):
    if table_name not in ALLOWED_TABLES:
        raise ValueError("Invalid table")
    cursor.execute(f"SELECT * FROM {table_name} WHERE id = ?", (uid,))
    return cursor.fetchall()
