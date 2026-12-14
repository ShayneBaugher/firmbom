"""Moved to ``firmbom.sbomtools.compare``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import compare as _moved

sys.modules[__name__] = _moved
