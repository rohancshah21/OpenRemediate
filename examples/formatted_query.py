def find_item(connection, name):
    cursor = connection.cursor()
    return cursor.execute(f"SELECT id FROM items WHERE name = '{name}'").fetchone()
