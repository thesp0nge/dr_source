import os
import subprocess
from flask import request

def show():
    value = request.args.get('value', '')
    os.system('/bin/echo -- ' + value)
