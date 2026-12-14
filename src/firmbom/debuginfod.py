"""Moved to ``firmbom.knowledge.debuginfod``; this module name is kept for callers and is the same module object."""

import sys

from .knowledge import debuginfod as _moved

sys.modules[__name__] = _moved
