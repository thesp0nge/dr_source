from flask import request

def read_value():
    return request.args.get('value', '')

def lookup(cursor):
    value = read_value()
    cursor.execute(f"SELECT id FROM items WHERE name = '{value}'")
