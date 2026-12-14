"""Moved to ``firmbom.knowledge.known_files``; this module name is kept for callers and is the same module object."""

import sys

from .knowledge import known_files as _moved

sys.modules[__name__] = _moved
