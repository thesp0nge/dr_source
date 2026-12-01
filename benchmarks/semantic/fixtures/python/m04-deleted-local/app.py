def wrapper():
    def render(): pass
    del render
    render()
wrapper()
