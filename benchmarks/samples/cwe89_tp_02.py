def delete_order(cursor, order_id: str):
    cursor.execute(f"DELETE FROM orders WHERE id = {order_id}")
