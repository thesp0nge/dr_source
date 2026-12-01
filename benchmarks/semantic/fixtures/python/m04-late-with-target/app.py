from service import render
def wrapper():
    render()
    with manager() as render: pass
wrapper()
