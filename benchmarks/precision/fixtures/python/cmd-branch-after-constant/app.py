import os
import subprocess
from flask import request

def show(use_request):
    if use_request:
        value = request.args.get('value', '')
    else:
        value = 'demo'
    value = 'demo'
    os.system('/bin/echo ' + value)
