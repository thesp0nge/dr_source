from flask import request
from renderers import render

def show():
    value = request.args.get('value', '')
    render('demo')
