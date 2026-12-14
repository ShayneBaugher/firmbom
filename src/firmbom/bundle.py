"""Moved to ``firmbom.sbomtools.bundle``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import bundle as _moved

sys.modules[__name__] = _moved
