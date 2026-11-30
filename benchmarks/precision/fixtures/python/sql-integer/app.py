from flask import request

def lookup(cursor):
    value = int(request.args.get('value', '0'))
    cursor.execute(f"SELECT id FROM items WHERE id = {value}")
