"""Moved to ``firmbom.sbomtools.identification``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import identification as _moved

sys.modules[__name__] = _moved
