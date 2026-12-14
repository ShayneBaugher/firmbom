"""Moved to ``firmbom.knowledge.kbdist``; this module name is kept for callers and is the same module object."""

import sys

from .knowledge import kbdist as _moved

sys.modules[__name__] = _moved
