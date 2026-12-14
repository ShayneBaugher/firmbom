"""Moved to ``firmbom.sbomtools.schemas``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import schemas as _moved

sys.modules[__name__] = _moved
