from service import render
from peer import render as replacement
def wrapper():
    global render
    render()
render = replacement
wrapper()
