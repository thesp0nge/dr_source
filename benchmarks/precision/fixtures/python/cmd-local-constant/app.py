import os
import subprocess
from flask import request

def render(value):
    os.system('/bin/echo ' + value)

def show():
    value = request.args.get('value', '')
    render('demo')
