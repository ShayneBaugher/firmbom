"""Moved to ``firmbom.sbomtools.sbomio``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import sbomio as _moved

sys.modules[__name__] = _moved
