from flask import request

def lookup(cursor):
    value = request.args.get('name', '')
    value = 'demo'
    cursor.execute("SELECT id FROM items WHERE name = '" + value + "'")
