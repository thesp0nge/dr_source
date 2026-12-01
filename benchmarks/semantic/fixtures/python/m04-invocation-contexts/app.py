from flask import request
from wrapper import wrapper
from service import render
from peer import render as other
value = request.args.get('value')
wrapper(render, value)
wrapper(other, value)
