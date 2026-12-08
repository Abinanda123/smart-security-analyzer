DEFAULT_STATUS = "ACTIVE"

def get_active_accounts(cursor):
    cursor.execute(f"SELECT * FROM accounts WHERE status = '{DEFAULT_STATUS}'")
    return cursor.fetchall()
