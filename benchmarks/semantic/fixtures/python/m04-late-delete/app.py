from service import render
def wrapper():
    render()
    del render
wrapper()
