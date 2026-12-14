"""Moved to ``firmbom.core.product_map``; this module name is kept for callers and is the same module object."""

import sys

from ..core import product_map as _moved

sys.modules[__name__] = _moved
