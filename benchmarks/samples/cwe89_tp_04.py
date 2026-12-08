def search_logs(cursor, term: str):
    cursor.execute("SELECT * FROM logs WHERE msg LIKE '%" + term + "%'")
    return cursor.fetchall()
