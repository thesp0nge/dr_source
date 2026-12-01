from service import render
def wrapper():
    render()
    from service import render
wrapper()
