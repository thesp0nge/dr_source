from html import escape
from flask import request

def lookup(cursor):
    value = escape(request.args.get('value', ''))
    cursor.execute("SELECT id FROM items WHERE id = " + value)
