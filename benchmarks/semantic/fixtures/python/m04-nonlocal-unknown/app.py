def outer(callback):
    def inner():
        nonlocal callback
        callback()
    return inner
