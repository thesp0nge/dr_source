from flask import request
from renderers import render as emit

def show():
    value = request.args.get('value', '')
    emit(value)
