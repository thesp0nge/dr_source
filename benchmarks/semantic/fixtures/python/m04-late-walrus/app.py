from service import render
def wrapper():
    render()
    (render := None)
wrapper()
