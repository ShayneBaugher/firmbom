"""Moved to ``firmbom.sbomtools.diff``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import diff as _moved

sys.modules[__name__] = _moved
