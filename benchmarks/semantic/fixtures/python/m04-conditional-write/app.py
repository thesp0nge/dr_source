from service import render
from peer import render as replacement
if flag:
    render = replacement
render()
