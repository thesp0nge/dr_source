from service import render
def wrapper():
    render('fixed')
    render = None
wrapper()
