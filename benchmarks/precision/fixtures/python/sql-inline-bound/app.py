from flask import request

def lookup(cursor):
    cursor.execute('SELECT id FROM items WHERE name = ?', (request.args.get('name', ''),))
