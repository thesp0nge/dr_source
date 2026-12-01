from service import render
from peer import render as replacement
globals()['render'] = replacement
render()
