"""Moved to ``firmbom.sbomtools.quality``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import quality as _moved

sys.modules[__name__] = _moved
