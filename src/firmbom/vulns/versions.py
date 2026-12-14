"""Moved to ``firmbom.core.vercmp``; this module name is kept for callers and is the same module object."""

import sys

from ..core import vercmp as _moved

sys.modules[__name__] = _moved
