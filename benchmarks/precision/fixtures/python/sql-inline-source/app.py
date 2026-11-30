from flask import request

def lookup(cursor):
    cursor.execute(f"SELECT id FROM items WHERE name = '{request.args.get('name', '')}'")
