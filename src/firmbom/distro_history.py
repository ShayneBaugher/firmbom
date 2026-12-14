"""Moved to ``firmbom.knowledge.distro_history``; this module name is kept for callers and is the same module object."""

import sys

from .knowledge import distro_history as _moved

sys.modules[__name__] = _moved
