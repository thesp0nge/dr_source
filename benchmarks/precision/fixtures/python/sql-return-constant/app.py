def read_value():
    return 'demo'

def lookup(cursor):
    value = read_value()
    cursor.execute(f"SELECT id FROM items WHERE name = '{value}'")
