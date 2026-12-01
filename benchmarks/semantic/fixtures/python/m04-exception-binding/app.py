from service import render
from peer import render as replacement
try:
    from peer import render
except ImportError:
    pass
render()
