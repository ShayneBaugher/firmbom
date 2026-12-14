"""Moved to ``firmbom.core.elf``; this module name is kept for callers and is the same module object."""

import sys

from ..core import elf as _moved

sys.modules[__name__] = _moved
