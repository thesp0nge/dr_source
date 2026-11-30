from shlex import quote
import os
import subprocess
from flask import request

def show():
    value = request.args.get('value', '')
    word = quote(value)
    os.system('/bin/echo -- ' + word)
