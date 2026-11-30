from external_adapter import render
from flask import request
value = request.args.get('value')
render(value)
