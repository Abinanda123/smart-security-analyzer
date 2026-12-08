def get_recent_events(cursor, limit: str):
    cursor.execute("SELECT * FROM events LIMIT {}".format(int(limit)))
    return cursor.fetchall()
