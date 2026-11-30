from flask import request

def lookup(cursor):
    value = 'demo'
    value = request.args.get('name', '')
    cursor.execute("SELECT id FROM items WHERE name = '" + value + "'")
