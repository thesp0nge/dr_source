from flask import request

class Recorder:
    def execute(self, text):
        self.last = text

def lookup():
    conn = Recorder()
    value = request.args.get('value', '0')
    conn.execute("SELECT id FROM items WHERE id = " + value)
