"""Moved to ``firmbom.sbomtools.supplier_check``; this module name is kept for callers and is the same module object."""

import sys

from .sbomtools import supplier_check as _moved

sys.modules[__name__] = _moved
