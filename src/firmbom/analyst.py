"""Moved to ``firmbom.sbomtools.analyst``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import analyst as _moved

sys.modules[__name__] = _moved
