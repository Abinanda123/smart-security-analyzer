def count_audit_logs(cursor):
    cursor.execute("SELECT count(*) FROM audit_log")
    return cursor.fetchone()
