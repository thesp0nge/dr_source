import sqlite3
from flask import request

def lookup():
    conn = sqlite3.connect(':memory:')
    conn.execute('CREATE TABLE items (id INTEGER)')
    value = request.args.get('value', '0')
    conn.execute("SELECT id FROM items WHERE id = " + value)
