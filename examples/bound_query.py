def find_item(connection, name):
    cursor = connection.cursor()
    return cursor.execute("SELECT id FROM items WHERE name = ?", (name,)).fetchone()
