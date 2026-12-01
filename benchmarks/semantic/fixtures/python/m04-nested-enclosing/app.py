def outer():
    def render():
        pass
    def inner():
        render()
    inner()
outer()
