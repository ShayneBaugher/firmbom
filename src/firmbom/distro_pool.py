"""Moved to ``firmbom.knowledge.distro_pool``; this module name is kept for callers and is the same module object."""

import sys

from .knowledge import distro_pool as _moved

sys.modules[__name__] = _moved
