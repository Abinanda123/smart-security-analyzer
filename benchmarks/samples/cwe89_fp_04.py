def insert_items(cursor, rows: list):
    cursor.executemany("INSERT INTO items VALUES (?, ?)", rows)
