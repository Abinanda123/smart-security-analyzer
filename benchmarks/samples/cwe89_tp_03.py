def get_items_by_category(cursor, category: str):
    cursor.execute("SELECT * FROM items WHERE cat = '%s'" % category)
    return cursor.fetchall()
