import os
import subprocess
from flask import request

def show():
    value = request.args.get('value', '')
    subprocess.run(['/bin/echo', '--', value], shell=False)
