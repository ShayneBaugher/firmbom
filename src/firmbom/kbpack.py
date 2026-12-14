"""Moved to ``firmbom.knowledge.kbpack``; this module name is kept for callers and is the same module object."""

import sys

from .knowledge import kbpack as _moved

sys.modules[__name__] = _moved
