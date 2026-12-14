"""Moved to ``firmbom.core.textscan``; this module name is kept for callers and is the same module object."""

import sys

from ..core import textscan as _moved

sys.modules[__name__] = _moved
